//! The work VPN gateway's state, as an explicit machine (core-and-federation.md, "A
//! rebuild, not a port"). Go kept it as the strings a control status carried, a switch
//! file's boolean and whatever Operation happened to be running; here it is one enum the
//! family's reads, switch, upgrade and readiness check all match on.
//!
//! - **[`GatewayState`]**: `NeedsSetup`, `Unreachable`, `Off`, `On` with its [`Tunnel`],
//!   `Switching` toward off or on, or `Upgrading`. [`GatewayState::observed`] is the one
//!   place it is decided, from the last read of the gateway, the first setup step that does
//!   not hold and what the family has in flight.
//! - **[`Activity`]**: what the family has in flight, `Idle`, `Switching` or `Upgrading`.
//!   [`Known::begin`] is the only transition out of `Idle`; it answers an [`InFlight`] guard,
//!   and dropping the guard is the only transition back, so a switch or an upgrade that
//!   ends any way, a panic or a cancel included, leaves the family idle.
//! - **[`SwitchState`]**: the contract's four switch states, read from a `GatewayState`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::gateway::GatewayError;
use crate::protocol::{Health, Status, VpnState};

/// Which way a switch turns the work VPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Toward {
    Off,
    On,
}

impl Toward {
    pub fn as_str(self) -> &'static str {
        match self {
            Toward::Off => "off",
            Toward::On => "on",
        }
    }
}

/// The tunnel of a gateway that is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tunnel {
    Connected,
    /// It waits on the person: a fresh code for `attempt`, a refused code, or a session
    /// to renew by hand.
    NeedsCode {
        state: VpnState,
        attempt: Option<String>,
    },
    /// On its way without the person.
    Connecting(VpnState),
    /// Disconnected, with the gateway's reason when it gave one.
    Down {
        problem: Option<String>,
    },
}

/// What a read of the gateway found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// The gateway answered with this status.
    Answered(Status),
    /// It did not answer, or not in a protocol this build speaks.
    Failed(String),
}

impl Reading {
    pub fn of(result: &Result<Status, GatewayError>) -> Reading {
        match result {
            Ok(status) => Reading::Answered(status.clone()),
            Err(error) => Reading::Failed(error.to_string()),
        }
    }
}

/// The work VPN gateway's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayState {
    /// A setup step does not hold, so the gateway cannot be relied on until it is set up.
    NeedsSetup { step: String, detail: String },
    /// The gateway does not answer.
    Unreachable { why: String },
    /// The person turned the work VPN off.
    Off,
    /// The gateway answers and the person has not turned it off.
    On(Tunnel),
    /// A switch is in flight.
    Switching { toward: Toward },
    /// The cloud gateway's daemon is being replaced.
    Upgrading,
}

/// What the family has in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    Idle,
    Switching(Toward),
    Upgrading,
}

/// The first setup step that did not hold at the last checklist read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub step: String,
    pub detail: String,
}

impl GatewayState {
    /// The state from what the family last read and has in flight. What is in flight comes
    /// first; then a gateway the person turned off; then a gateway that answered, with how
    /// its tunnel stands. A gateway that does not answer needs setup when the checklist
    /// names a step that does not hold, and is unreachable otherwise.
    pub fn observed(reading: Option<&Reading>, gap: Option<&Gap>, activity: Activity) -> Self {
        match activity {
            Activity::Switching(toward) => return GatewayState::Switching { toward },
            Activity::Upgrading => return GatewayState::Upgrading,
            Activity::Idle => {}
        }
        let tunnel = match reading {
            Some(Reading::Answered(status)) => match status.vpn_state() {
                Ok(VpnState::Off) => return GatewayState::Off,
                Ok(VpnState::Connected) => Ok(Tunnel::Connected),
                Ok(state) if state.needs_login() => Ok(Tunnel::NeedsCode {
                    state,
                    attempt: Some(status.attempt_id.clone()).filter(|a| !a.is_empty()),
                }),
                Ok(state) if state.moving() => Ok(Tunnel::Connecting(state)),
                Ok(_) => Ok(Tunnel::Down {
                    problem: Some(status.problem.clone()).filter(|p| !p.is_empty()),
                }),
                Err(unknown) => Err(format!("the gateway needs a compatible Forge: {unknown}")),
            },
            Some(Reading::Failed(why)) => Err(why.clone()),
            None => Err("forged has not read the gateway yet".to_owned()),
        };
        match (tunnel, gap) {
            (Ok(tunnel), _) => GatewayState::On(tunnel),
            (Err(_), Some(gap)) => GatewayState::NeedsSetup {
                step: gap.step.clone(),
                detail: gap.detail.clone(),
            },
            (Err(why), None) => GatewayState::Unreachable { why },
        }
    }

    /// The state in a phrase, as the vpn View's summary says it.
    pub fn phrase(&self) -> String {
        match self {
            GatewayState::NeedsSetup { step, .. } => format!("needs setup at its {step} step"),
            GatewayState::Unreachable { why } => format!("unreachable: {why}"),
            GatewayState::Off => "off".into(),
            GatewayState::On(Tunnel::Connected) => "on and connected".into(),
            GatewayState::On(Tunnel::NeedsCode { state, .. }) => {
                format!("on and {state}, waiting on a fresh code")
            }
            GatewayState::On(Tunnel::Connecting(state)) => format!("on and {state}"),
            GatewayState::On(Tunnel::Down { problem }) => match problem {
                Some(problem) => format!("on but disconnected ({problem})"),
                None => "on but disconnected".into(),
            },
            GatewayState::Switching { toward } => format!("switching {}", toward.as_str()),
            GatewayState::Upgrading => "upgrading its daemon".into(),
        }
    }
}

/// The contract's switch states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchState {
    Off,
    On,
    NeedsCode,
    Down,
}

impl SwitchState {
    pub fn wire(self) -> &'static str {
        match self {
            SwitchState::Off => "off",
            SwitchState::On => "on",
            SwitchState::NeedsCode => "needs-code",
            SwitchState::Down => "down",
        }
    }
}

/// The switch on this computer: its state and a sentence that begins with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchReading {
    pub state: SwitchState,
    pub detail: String,
}

impl SwitchReading {
    pub fn new(state: SwitchState, rest: &str) -> Self {
        Self {
            state,
            detail: format!("{}: {rest}", state.wire()),
        }
    }

    pub fn row(&self) -> serde_json::Value {
        serde_json::json!({"state": self.state.wire(), "detail": self.detail})
    }

    /// The switch where the gateway runs on this computer: the gateway's own state.
    pub fn of_gateway(state: &GatewayState) -> SwitchReading {
        match state {
            GatewayState::Off => SwitchReading::new(
                SwitchState::Off,
                "you turned the work VPN off on this computer; the tunnel is stopped and the gateway answers work names as public DNS does.",
            ),
            GatewayState::On(Tunnel::Connected) => SwitchReading::new(
                SwitchState::On,
                "the tunnel on this computer is up and the gateway answers work names.",
            ),
            GatewayState::On(Tunnel::NeedsCode { state, .. }) => SwitchReading::new(
                SwitchState::NeedsCode,
                &format!("the tunnel on this computer is {state} and waits on a fresh code."),
            ),
            GatewayState::On(Tunnel::Connecting(state)) => SwitchReading::new(
                SwitchState::Down,
                &format!("the tunnel on this computer is {state}."),
            ),
            GatewayState::On(Tunnel::Down { problem }) => SwitchReading::new(
                SwitchState::Down,
                &match problem {
                    Some(problem) => {
                        format!("the tunnel on this computer is disconnected ({problem}).")
                    }
                    None => "the tunnel on this computer is disconnected.".into(),
                },
            ),
            GatewayState::Unreachable { .. } => SwitchReading::new(
                SwitchState::Down,
                "the gateway on this computer is not running; sw vpn setup starts it.",
            ),
            GatewayState::NeedsSetup { step, .. } => SwitchReading::new(
                SwitchState::Down,
                &format!("the gateway's {step} step does not hold; sw vpn setup fixes it."),
            ),
            GatewayState::Switching { toward } => SwitchReading::new(
                SwitchState::Down,
                &format!(
                    "the work VPN is being switched {} on this computer.",
                    toward.as_str()
                ),
            ),
            GatewayState::Upgrading => {
                SwitchReading::new(SwitchState::Down, "the gateway's daemon is being replaced.")
            }
        }
    }
}

/// Why a switch or an upgrade cannot begin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Busy {
    #[error("the work VPN is already being switched {}", .0.as_str())]
    Switching(Toward),
    #[error("the cloud gateway's daemon is being replaced")]
    Upgrading,
}

/// What the family knows of the gateway between reads.
#[derive(Debug, Default)]
pub struct Known {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug)]
struct Inner {
    reading: Option<Reading>,
    health: Option<Health>,
    gap: Option<Gap>,
    activity: Activity,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            reading: None,
            health: None,
            gap: None,
            activity: Activity::Idle,
        }
    }
}

/// A switch or an upgrade in flight. Dropping it, however the work ended, is the
/// transition back to idle.
#[derive(Debug)]
pub struct InFlight {
    inner: Arc<Mutex<Inner>>,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        lock(&self.inner).activity = Activity::Idle;
    }
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Known {
    /// The state now.
    pub fn state(&self) -> GatewayState {
        let inner = lock(&self.inner);
        GatewayState::observed(inner.reading.as_ref(), inner.gap.as_ref(), inner.activity)
    }

    /// Records a read of the gateway.
    pub fn read(&self, reading: Reading) {
        lock(&self.inner).reading = Some(reading);
    }

    /// Records the latest gateway health report, or clears it when unreachable.
    pub fn observed_health(&self, health: Option<Health>) {
        lock(&self.inner).health = health;
    }

    /// The latest gateway health report observed by `vpn.observe.v1`.
    pub fn health(&self) -> Option<Health> {
        lock(&self.inner).health.clone()
    }

    /// Records the first setup step that did not hold at a checklist read, or none.
    pub fn checked(&self, gap: Option<Gap>) {
        lock(&self.inner).gap = gap;
    }

    /// The transition out of idle: refused while something else is in flight.
    pub fn begin(&self, activity: Activity) -> Result<InFlight, Busy> {
        let mut inner = lock(&self.inner);
        match inner.activity {
            Activity::Switching(toward) => Err(Busy::Switching(toward)),
            Activity::Upgrading => Err(Busy::Upgrading),
            Activity::Idle => {
                inner.activity = activity;
                Ok(InFlight {
                    inner: self.inner.clone(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answered(state: &str) -> Reading {
        Reading::Answered(Status {
            protocol: 1,
            state: state.into(),
            attempt_id: "a-7".into(),
            ..Status::default()
        })
    }

    #[test]
    fn the_state_is_decided_in_one_order() {
        let gap = Gap {
            step: "split DNS".into(),
            detail: "not sent".into(),
        };
        assert_eq!(
            GatewayState::observed(Some(&answered("connected")), None, Activity::Idle),
            GatewayState::On(Tunnel::Connected)
        );
        assert_eq!(
            GatewayState::observed(Some(&answered("off")), Some(&gap), Activity::Idle),
            GatewayState::Off
        );
        assert_eq!(
            GatewayState::observed(Some(&answered("connected")), Some(&gap), Activity::Idle),
            GatewayState::On(Tunnel::Connected)
        );
        assert!(matches!(
            GatewayState::observed(
                Some(&Reading::Failed("not running".into())),
                Some(&gap),
                Activity::Idle
            ),
            GatewayState::NeedsSetup { .. }
        ));
        assert_eq!(
            GatewayState::observed(
                Some(&answered("connected")),
                None,
                Activity::Switching(Toward::Off)
            ),
            GatewayState::Switching {
                toward: Toward::Off
            }
        );
        assert_eq!(
            GatewayState::observed(Some(&answered("needs-code")), None, Activity::Idle),
            GatewayState::On(Tunnel::NeedsCode {
                state: VpnState::NeedsCode,
                attempt: Some("a-7".into())
            })
        );
        assert!(matches!(
            GatewayState::observed(Some(&answered("warp")), None, Activity::Idle),
            GatewayState::Unreachable { .. }
        ));
        assert!(matches!(
            GatewayState::observed(None, None, Activity::Idle),
            GatewayState::Unreachable { .. }
        ));
        assert_eq!(
            SwitchReading::of_gateway(&GatewayState::Off).state,
            SwitchState::Off
        );
        assert!(
            SwitchReading::of_gateway(&GatewayState::Upgrading)
                .detail
                .starts_with("down: ")
        );
    }

    #[test]
    fn only_idle_begins_and_a_dropped_guard_returns_to_idle() {
        let known = Known::default();
        let switching = known
            .begin(Activity::Switching(Toward::On))
            .expect("idle begins");
        assert_eq!(
            known.begin(Activity::Upgrading).map(drop),
            Err(Busy::Switching(Toward::On))
        );
        assert!(matches!(known.state(), GatewayState::Switching { .. }));
        drop(switching);
        let upgrading = known.begin(Activity::Upgrading).expect("idle again");
        assert_eq!(known.state(), GatewayState::Upgrading);
        drop(upgrading);
        assert!(matches!(known.state(), GatewayState::Unreachable { .. }));
    }
}
