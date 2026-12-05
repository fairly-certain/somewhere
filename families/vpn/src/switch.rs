//! The work VPN switch on the computer this daemon runs on: `vpn.off.v1` and `vpn.on.v1`,
//! so a person can see a work site, such as corp.example.com, as the public sees it.
//!
//! Which switch a computer has is [`Kind`], from the placement:
//!
//! - **`Gateway`**: the gateway runs here, the native placement. Off tells the gateway,
//!   which stops the tunnel, keeps itself from reconnecting and answers work names as public
//!   DNS does; on tells it to start the tunnel again, which then asks for a fresh code.
//! - **`Dns`**: this computer only uses the gateway. Off turns Tailscale DNS off here, which
//!   carries the work names' split DNS, so they resolve publicly; on turns it back on.
//!
//! Either way the switch record says this computer is off. Each changes routing at once, so
//! each is a person's idempotent write that the shipped default layer asks about, and the
//! daemon never submits one itself. A switch holds the `vpn-switch` workflow Lease and the
//! family's [`crate::state::Activity::Switching`] while it runs. Its result names the
//! machines whose guests share this computer's routes, and those that reach the company
//! network through the host's managed gateway instead ([`crate::placement::Route`]).

use std::marker::PhantomData;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::ProcessRequest;
use sw_kernel_types::{CapabilityDecl, EffectCall};
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Variant, Verb, complete, declare};

use crate::failure::VpnFailure;
use crate::input::VpnTargetArguments;
use crate::observe;
use crate::output::Machine;
use crate::protocol::{Action, Request, VpnState};
use crate::setup::Step;
use crate::state::{Activity, GatewayState, SwitchReading, SwitchState, Toward, Tunnel};
use crate::{ADAPTER, Family, RegisterError, workflow};

/// Which switch this computer has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Gateway,
    Dns,
}

impl Kind {
    fn of(family: &Family) -> Kind {
        match (&family.reach.gateway, family.reach.placement.here()) {
            (Some(_), true) => Kind::Gateway,
            _ => Kind::Dns,
        }
    }
}

/// How long `vpn.on.v1` waits for a starting tunnel to ask for its code, and how often it
/// looks: hypotheses, as Go's were.
const ON_SETTLE: SignedDuration = SignedDuration::from_secs(15);
const ON_POLL: SignedDuration = SignedDuration::from_millis(500);

/// The switch on this computer now. Where the gateway runs here it is the gateway's state
/// as the family last read it, and on only with the resolver guards naming the gateway.
pub(crate) async fn reading(family: &Family) -> SwitchReading {
    let reach = &family.reach;
    match Kind::of(family) {
        Kind::Gateway => {
            let state = family.known.state();
            if state == GatewayState::On(Tunnel::Connected)
                && reach.guards
                && let Some(steps) = &reach.steps
            {
                match steps
                    .check(Step::ResolverGuards, reach.gateway.as_ref())
                    .await
                {
                    Ok(guards) if !guards.holds => {
                        return SwitchReading::new(
                            SwitchState::Down,
                            &format!(
                                "the tunnel is up, but {}; sw vpn setup fixes it.",
                                guards.detail
                            ),
                        );
                    }
                    _ => {}
                }
            }
            SwitchReading::of_gateway(&state)
        }
        Kind::Dns => {
            if reach.host.switched_off() {
                return SwitchReading::new(
                    SwitchState::Off,
                    "you turned the work VPN off on this computer, so Tailscale DNS is off here and work names resolve publicly; the tunnel is the gateway host's.",
                );
            }
            match accepts_dns(family).await {
                Err(why) => SwitchReading::new(SwitchState::Down, &format!("{why}.")),
                Ok(false) => SwitchReading::new(
                    SwitchState::Down,
                    "Tailscale DNS is off on this computer, so work names do not reach the gateway; sw vpn on turns it on.",
                ),
                Ok(true) => SwitchReading::new(
                    SwitchState::On,
                    "this computer sends work names to the gateway through Tailscale DNS; the tunnel is the gateway host's, which sw vpn status there shows.",
                ),
            }
        }
    }
}

fn tailscale(args: &[&str]) -> ProcessRequest {
    ProcessRequest {
        program: "tailscale".into(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        stdin: None,
        timeout: SignedDuration::from_secs(20),
        output_cap: 1 << 20,
    }
}

/// Whether Tailscale DNS is on for this computer.
async fn accepts_dns(family: &Family) -> Result<bool, String> {
    #[derive(Deserialize)]
    struct Prefs {
        #[serde(rename = "CorpDNS", default)]
        corp_dns: bool,
    }
    let unread =
        || "cannot read Tailscale's preferences; check that Tailscale is running".to_owned();
    let output = family
        .reach
        .runner
        .run(tailscale(&["debug", "prefs"]))
        .await
        .map_err(|_| unread())?;
    if output.status != 0 {
        return Err(unread());
    }
    serde_json::from_slice::<Prefs>(&output.stdout)
        .map(|p| p.corp_dns)
        .map_err(|_| unread())
}

/// Turns the switch `toward`, as the person.
async fn turn(family: &Family, kind: Kind, toward: Toward) -> Result<(), String> {
    let reach = &family.reach;
    match (kind, &reach.gateway) {
        (Kind::Gateway, Some(gateway)) => {
            let action = match toward {
                Toward::Off => Action::Off,
                Toward::On => Action::On,
            };
            let response = gateway
                .control(&Request::new(action))
                .await
                .map_err(|e| e.to_string())?;
            if !response.error.is_empty() {
                return Err(response.error);
            }
            // A starting tunnel gets past connecting before the reading names the code it
            // asks for.
            if toward == Toward::On {
                let deadline = reach.clock.now() + ON_SETTLE;
                while reach.clock.now() < deadline {
                    let moving = matches!(
                        observe::status(family, gateway).await.map(|s| s.vpn_state()),
                        Ok(Ok(state)) if state.moving() && state != VpnState::Authenticating
                    );
                    if !moving {
                        break;
                    }
                    reach.clock.sleep(ON_POLL).await;
                }
            }
        }
        _ => {
            let accept = format!("--accept-dns={}", toward == Toward::On);
            let output = reach
                .runner
                .run(tailscale(&["set", &accept]))
                .await
                .map_err(|e| e.to_string())?;
            if output.status != 0 {
                return Err(format!(
                    "tailscale set {accept}: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        }
    }
    reach.host.record_switch(toward == Toward::Off)
}

sw_verb::variants! {
    /// `vpn.off.v1`.
    pub(crate) Off = "vpn.off.v1", IdempotentWrite, Described::new(
        "Turn the default or named VPN off on this host.",
        "The person asked to turn a VPN off (optionally pass vpn).",
    )
    .avoid_when("Never to fix a down VPN: read readiness?subject=vpn.")
    .prerequisite("vpn configured", Some("Read sw://views/vpn."))
    .arguments(&[("vpn", "VPN profile ID; defaults to primary.")])
    .example(json!({}));
    /// `vpn.on.v1`.
    pub(crate) On = "vpn.on.v1", IdempotentWrite, Described::new(
        "Turn the default or named VPN back on.",
        "The VPN switch reads off and the person wants it back on.",
    )
    .avoid_when("A VPN waiting on a code needs vpn.connect.v1.")
    .prerequisite(
        "the vpn readiness subject is read",
        Some("sw://views/readiness?subject=vpn names what does not hold."),
    )
    .arguments(&[("vpn", "VPN profile ID; defaults to primary.")])
    .example(json!({}));
}

/// `vpn.off.v1` or `vpn.on.v1`, as its variant `S` names it, turning the switch `toward`.
struct Switch<S> {
    family: Arc<Family>,
    toward: Toward,
    variant: PhantomData<fn() -> S>,
}

impl<S: Variant<Class = IdempotentWrite>> Verb for Switch<S> {
    const NAME: &'static str = S::NAME;
    type Input = VpnTargetArguments;
    type Output = Machine;
    type Class = S::Class;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        S::describe()
    }

    async fn run(
        &self,
        input: VpnTargetArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, VpnFailure> {
        let family = &self.family;
        if let Some(target) = input.vpn.as_deref()
            && (target != family.reach.default_vpn || family.reach.multi_gateway.is_some())
        {
            if !family.reach.profiles.contains_key(target) {
                return Err(VpnFailure::SwitchFailed {
                    why: format!("unknown VPN profile {target:?}"),
                    detail: format!(
                        "configured VPN profiles: {:?}",
                        family.reach.profiles.keys().collect::<Vec<_>>()
                    ),
                });
            }
            if let Some(mg) = &family.reach.multi_gateway {
                let action = match self.toward {
                    Toward::Off => "down",
                    Toward::On => "up",
                };
                if let Err(why) = mg.control(action, target).await {
                    return Err(VpnFailure::SwitchFailed {
                        why: why.chars().take(300).collect(),
                        detail: format!("multi-vpn {action} failed for {target}"),
                    });
                }
            }
            if let Err(why) = family
                .reach
                .host
                .record_profile_switch(target, self.toward == Toward::Off)
            {
                return Err(VpnFailure::SwitchFailed {
                    why,
                    detail: format!("failed to persist switch for {target}"),
                });
            }
            let state = match self.toward {
                Toward::Off => SwitchState::Off,
                Toward::On => SwitchState::On,
            };
            let detail = format!("VPN {target} is {}", state.wire());
            let mut machine = SwitchReading::new(state, &detail).row();
            machine["vpn"] = json!(target);
            machine["guests"] = json!([]);
            return Ok(Ran::new(
                Machine { machine },
                json!({"vpn": target, "toward": self.toward.as_str(), "state": state.wire(), "switch": "profile"}),
                detail,
            ));
        }
        let kind = Kind::of(family);
        let in_flight = family
            .known
            .begin(Activity::Switching(self.toward))
            .map_err(VpnFailure::Busy)?;
        let turned = turn(family, kind, self.toward).await;
        drop(in_flight);
        if let (Kind::Gateway, Some(gateway)) = (kind, &family.reach.gateway) {
            let _ = observe::status(family, gateway).await;
        }
        let after = reading(family).await;
        let done = match self.toward {
            Toward::Off => after.state == SwitchState::Off,
            Toward::On => after.state != SwitchState::Off,
        };
        if let Err(why) = &turned {
            return Err(VpnFailure::SwitchFailed {
                why: why.chars().take(300).collect(),
                detail: after.detail,
            });
        }
        if !done {
            return Err(VpnFailure::SwitchNotDone(after.detail));
        }
        let mut summary = format!("The work VPN is {}", after.detail);
        if after.state == SwitchState::NeedsCode {
            summary.push_str(" Enter a fresh code with vpn.connect.v1 (sw vpn connect).");
        }
        let mut machine = after.row();
        machine["guests"] = json!([]);
        Ok(Ran::new(
            Machine { machine },
            json!({"toward": self.toward.as_str(), "state": after.state.wire(), "switch": match kind { Kind::Gateway => "gateway", Kind::Dns => "dns" }}),
            summary,
        ))
    }
}

/// The declaration of the switch `S`, turning it `toward`, on the `vpn-switch` workflow.
fn switch<S: Variant<Class = IdempotentWrite>>(
    family: &Arc<Family>,
    toward: Toward,
) -> Result<CapabilityDecl, RegisterError> {
    let verb = Switch::<S> {
        family: family.clone(),
        toward,
        variant: PhantomData,
    };
    Ok(complete(declare(verb, ADAPTER).options(|o| {
        o.timeout = SignedDuration::from_mins(1);
        o.leases = workflow("vpn-switch", SignedDuration::from_mins(2));
    }))?)
}

/// Registers both switches, each on the `vpn-switch` workflow.
pub(crate) fn register(composer: &mut Composer, family: &Arc<Family>) -> Result<(), RegisterError> {
    composer.capability(switch::<Off>(family, Toward::Off)?);
    composer.capability(switch::<On>(family, Toward::On)?);
    Ok(())
}
