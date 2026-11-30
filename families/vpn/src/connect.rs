//! `vpn.connect.v1`: connects the work VPN through the gateway's control path, wherever the
//! gateway runs. When the gateway asks for a fresh code it raises a `code_entry` interaction
//! carrying the gateway's own request ID, and the answer's code goes once, with that ID, to
//! the gateway: in the request body on the native gateway's socket, on standard input over
//! Tailscale SSH to the cloud one. A gateway that has moved on to a newer request refuses
//! it, and the Operation asks again as the next attempt. It succeeds only once the gateway
//! reports connected.
//!
//! A run is two explicit decisions. What it sends first is [`First`], from what became of
//! the interaction: `Forward` a code the person just gave, `Read` the gateway again after a
//! check or an answer without a code, or `Start` it. What it does with the gateway's answer
//! is [`ConnectStep`]: `Settle`, `Fail`, `Ask` for a code, or `Poll` a tunnel on its way,
//! which the run does itself every two seconds within its limit.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_kernel_types::{
    Code, EffectCall, InteractionKind, InteractionReply, InteractionRequest, Place, SecretPath,
};
use sw_verb::{Answer, Asks, Described, IdempotentWrite, Interactive, NoArguments, Ran, Verb};

use crate::failure::VpnFailure;
use crate::gateway::Gateway;
use crate::observe;
use crate::output::Machine;
use crate::placement::Placement;
use crate::protocol::{Action, Request, STALE_ATTEMPT, Status, VpnState};
use crate::{Family, reason};

/// How long a code request stays open, how often it is checked without an answer, how
/// often a connecting tunnel is read, and how long one run may wait for it: the Go daemon's
/// hypotheses.
pub(crate) const CODE_EXPIRY: SignedDuration = SignedDuration::from_mins(5);
const CODE_CHECK: SignedDuration = SignedDuration::from_secs(10);
const POLL: SignedDuration = SignedDuration::from_secs(2);
pub(crate) const CONNECT_LIMIT: SignedDuration = SignedDuration::from_mins(10);

/// What a run sends the gateway first.
#[derive(Debug, PartialEq, Eq)]
pub enum First<'a> {
    /// The code the person just gave, for the gateway's request it was asked for.
    Forward {
        request: &'a str,
        code: &'a sw_kernel_types::Secret,
    },
    /// Nothing but a status read: woken to check, or answered without a code.
    Read,
    /// Make sure the gateway is connecting.
    Start,
}

impl<'a> First<'a> {
    pub fn of(latest: Option<&'a InteractionReply>) -> Self {
        match latest {
            None => First::Start,
            Some(InteractionReply {
                code: Some(code),
                request: Some(request),
                ..
            }) => First::Forward { request, code },
            Some(_) => First::Read,
        }
    }
}

/// What a run does with the gateway's status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectStep {
    Settle,
    /// It cannot connect without something the person must do elsewhere.
    Fail {
        reason: sw_kernel_types::Reason,
        code: Code,
        message: String,
    },
    /// Ask for a fresh code for the gateway's request.
    Ask {
        attempt: String,
    },
    /// On its way: read it again.
    Poll,
}

impl ConnectStep {
    /// The step from the gateway's state, and whether the person was asked already.
    pub fn decide(state: VpnState, status: &Status, asked: bool) -> Self {
        let problem = if status.problem.is_empty() {
            String::new()
        } else {
            format!(" ({})", status.problem)
        };
        match state {
            VpnState::Connected => ConnectStep::Settle,
            VpnState::Off => ConnectStep::Fail {
                reason: reason::SW_VPN_OFF,
                code: Code::Failed,
                message: "The person turned the work VPN off. Turn it on with sw vpn on.".into(),
            },
            VpnState::NeedsCode => ConnectStep::Ask {
                attempt: status.attempt_id.clone(),
            },
            VpnState::AuthenticationFailed | VpnState::ManualRenewalRequired => ConnectStep::Fail {
                reason: reason::SW_VPN_NOT_CONNECTED,
                code: Code::AuthenticationFailed,
                message: format!(
                    "The work VPN is {state}{problem}. Connect again with a fresh code."
                ),
            },
            VpnState::Disconnected if asked => ConnectStep::Fail {
                reason: reason::SW_VPN_NOT_CONNECTED,
                code: Code::AuthenticationFailed,
                message: format!(
                    "The work VPN is {state}{problem}. Connect again with a fresh code."
                ),
            },
            VpnState::Disconnected
            | VpnState::Connecting
            | VpnState::Reconnecting
            | VpnState::Authenticating => ConnectStep::Poll,
        }
    }
}

/// Whether a gateway in `state` needs a connect request: one not connected, connecting,
/// asking for a code or turned off.
fn starts_connecting(state: VpnState) -> bool {
    !matches!(
        state,
        VpnState::Connected
            | VpnState::Connecting
            | VpnState::Reconnecting
            | VpnState::Authenticating
            | VpnState::NeedsCode
            | VpnState::Off
    )
}

/// `vpn.connect.v1`.
pub(crate) struct Connect {
    pub(crate) family: Arc<Family>,
}

impl Connect {
    /// The gateway's status after the first request.
    async fn first(&self, gateway: &Gateway, first: First<'_>) -> Result<Status, VpnFailure> {
        let family = &self.family;
        match first {
            First::Forward { request, code } => {
                let answer = gateway
                    .control(&Request::code(request, code))
                    .await
                    .map_err(VpnFailure::Gateway)?;
                match answer.error.as_str() {
                    "" => Ok(answer.status),
                    STALE_ATTEMPT => observe::status(family, gateway)
                        .await
                        .map_err(VpnFailure::Gateway),
                    other => Err(VpnFailure::Control(other.to_owned())),
                }
            }
            First::Read => observe::status(family, gateway)
                .await
                .map_err(VpnFailure::Gateway),
            First::Start => {
                let status = observe::status(family, gateway)
                    .await
                    .map_err(VpnFailure::Gateway)?;
                let state = status.vpn_state().map_err(VpnFailure::UnknownState)?;
                if !starts_connecting(state) {
                    return Ok(status);
                }
                let answer = gateway
                    .control(&Request::new(Action::Connect))
                    .await
                    .map_err(VpnFailure::Gateway)?;
                if answer.error.is_empty() {
                    Ok(answer.status)
                } else {
                    Err(VpnFailure::Control(answer.error))
                }
            }
        }
    }
}

impl Verb for Connect {
    const NAME: &'static str = "vpn.connect.v1";
    type Input = NoArguments;
    type Output = Machine;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Connect the work VPN, asking the person for a fresh code where they act.",
            "The work VPN waits on a code and a machine or a QA read needs the company network.",
        )
        .avoid_when(
            "The gateway is not set up. The code is the person's: never ask for it or pass it yourself.",
        )
        .prerequisite(
            "the vpn readiness subject is read",
            Some(
                "sw://views/readiness?subject=vpn names each vpn step that does not hold and what fixes it.",
            ),
        )
        .example(json!({}))
    }

    /// Never called: [`Interactive::undriven`] refuses a caller outside the kernel's driver
    /// before its arguments are read.
    async fn run(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, VpnFailure> {
        Err(VpnFailure::ConnectOnlyAsked)
    }
}

impl Interactive for Connect {
    /// A connect runs only as an interaction, as it always refused outside the driver.
    fn undriven(&self) -> Option<VpnFailure> {
        Some(VpnFailure::ConnectOnlyAsked)
    }

    async fn step(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<Machine>, VpnFailure> {
        let family = &self.family;
        let reach = &family.reach;
        let Some(gateway) = &reach.gateway else {
            return Err(VpnFailure::NoGateway(
                "this placement has no gateway to connect".into(),
            ));
        };
        let asked = latest.is_some();
        let mut status = self.first(gateway, First::of(latest)).await?;
        let deadline = reach.clock.now() + CONNECT_LIMIT;
        loop {
            let state = status.vpn_state().map_err(VpnFailure::UnknownState)?;
            match ConnectStep::decide(state, &status, asked) {
                ConnectStep::Settle => {
                    let machine = status
                        .contract(reach.contract_version)
                        .map_err(VpnFailure::UnknownState)?;
                    return Ok(Answer::Done(Ran::new(
                        Machine { machine },
                        json!({"placement": reach.placement.as_str(), "state": state.wire()}),
                        "The work VPN is connected.",
                    )));
                }
                ConnectStep::Fail {
                    reason,
                    code,
                    message,
                } => {
                    return Err(VpnFailure::CannotConnect {
                        reason,
                        code,
                        message,
                    });
                }
                ConnectStep::Ask { attempt } => {
                    return Ok(Answer::Ask(InteractionRequest {
                        kind: InteractionKind::CodeEntry,
                        subject: "work-vpn".into(),
                        account: Some("vpn".into()),
                        purpose: "The work VPN asked for a fresh code to connect this computer to the company network.".into(),
                        place: Place::App,
                        consumer: Some("sw-vpnd".into()),
                        secret_path: match reach.placement {
                            Placement::Native | Placement::Userspace => SecretPath::RequestBodyOnce,
                            Placement::Remote | Placement::Local => SecretPath::StdinOnce,
                        },
                        request: Some(attempt).filter(|a| !a.is_empty()),
                        expiry: CODE_EXPIRY,
                        check: Some(CODE_CHECK),
                    }));
                }
                ConnectStep::Poll => {
                    if reach.clock.now() >= deadline {
                        return Err(VpnFailure::ConnectTimeout(state));
                    }
                    reach.clock.sleep(POLL).await;
                    status = observe::status(family, gateway)
                        .await
                        .map_err(VpnFailure::Gateway)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connect_asks_settles_fails_or_polls_by_the_gateways_state() {
        let status = Status {
            protocol: 1,
            state: "needs-code".into(),
            attempt_id: "req-9".into(),
            ..Status::default()
        };
        assert_eq!(
            ConnectStep::decide(VpnState::NeedsCode, &status, false),
            ConnectStep::Ask {
                attempt: "req-9".into()
            }
        );
        assert_eq!(
            ConnectStep::decide(VpnState::Connected, &status, true),
            ConnectStep::Settle
        );
        assert_eq!(
            ConnectStep::decide(VpnState::Connecting, &status, false),
            ConnectStep::Poll
        );
        assert_eq!(
            ConnectStep::decide(VpnState::Disconnected, &status, false),
            ConnectStep::Poll
        );
        assert!(matches!(
            ConnectStep::decide(VpnState::Disconnected, &status, true),
            ConnectStep::Fail { .. }
        ));
        assert!(matches!(
            ConnectStep::decide(VpnState::Off, &status, false),
            ConnectStep::Fail { reason, .. } if reason == reason::SW_VPN_OFF
        ));
        assert!(starts_connecting(VpnState::Disconnected));
        assert!(!starts_connecting(VpnState::Off));

        let code = sw_kernel_types::Secret::new("424242".into());
        let reply = InteractionReply {
            attempt: sw_kernel_types::AttemptNo::new(std::num::NonZeroU32::MIN),
            request: Some("req-9".into()),
            answered: true,
            code: Some(code),
        };
        assert!(matches!(
            First::of(Some(&reply)),
            First::Forward {
                request: "req-9",
                ..
            }
        ));
        let checked = InteractionReply {
            code: None,
            answered: false,
            ..reply.clone()
        };
        assert_eq!(First::of(Some(&checked)), First::Read);
        assert_eq!(First::of(None), First::Start);
    }
}
