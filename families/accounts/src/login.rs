//! The two logins a person finishes where Forge cannot see: `aws.login.v1`, in the
//! terminal where the login helper asks for the MFA code, and `gcloud.login.v1`, on
//! Google's sign-in page in the browser. Each names the account and why in its interaction
//! request before anything is asked of the person, waits on the attempt with a deadline,
//! and records success only once its own check sees the person signed in. Neither changes
//! anything itself, so each is a repeatable read. An attempt nobody answers ends the
//! Operation `timeout` with `SW_INTERACTION_EXPIRED`, which the kernel decides.
//!
//! A login's progress is [`LoginAt`], read from what became of the interaction the
//! Operation last raised, and one run's move is [`LoginStep`], decided from it and the
//! check, so the four outcomes are one exhaustive match:
//!
//! - **`Unasked`** (no interaction yet), **`Waiting`** (the open attempt woke for its
//!   check) or **`Answered`** (the person said they signed in).
//! - **`Settle`** once the check sees the person signed in, whatever the progress;
//!   **`Refuse`** when nothing could ever sign in, such as no profile configured; otherwise
//!   **`Ask`**, which the kernel keeps as the open attempt while it is open and makes the
//!   next attempt after an answer the check did not bear out.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_kernel_types::{
    AttemptNo, Checked, EffectCall, InteractionKind, InteractionReply, InteractionRequest, Place,
    SecretPath,
};
use sw_verb::{Answer, Asks, Described, Interactive, NoArguments, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::accounts::{AccountState, Service};
use crate::aws::SessionState;
use crate::failure::AccountsFailure;
use crate::output::Machine;

/// How long a login attempt stays open, and how often it is checked without an answer:
/// the Go daemon's hypotheses for the AWS login, which the Google login shares.
pub const LOGIN_EXPIRY: SignedDuration = SignedDuration::from_mins(15);
pub const LOGIN_CHECK: SignedDuration = SignedDuration::from_secs(15);

/// Where a login stands at one run of its handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginAt {
    Unasked,
    Waiting(AttemptNo),
    Answered(AttemptNo),
}

impl LoginAt {
    pub fn of(latest: Option<&InteractionReply>) -> Self {
        match latest {
            None => LoginAt::Unasked,
            Some(reply) if reply.answered => LoginAt::Answered(reply.attempt),
            Some(reply) => LoginAt::Waiting(reply.attempt),
        }
    }
}

/// What one run of a login does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginStep {
    Settle,
    Refuse,
    /// Ask the person; `again` when their answer was not borne out by the check.
    Ask {
        again: bool,
    },
}

impl LoginStep {
    /// The move from `at` given whether the check sees the person signed in and whether a
    /// sign-in is possible at all.
    pub fn decide(at: LoginAt, signed_in: bool, possible: bool) -> Self {
        match (signed_in, possible, at) {
            (true, _, _) => LoginStep::Settle,
            (false, false, _) => LoginStep::Refuse,
            (false, true, LoginAt::Answered(_)) => LoginStep::Ask { again: true },
            (false, true, LoginAt::Unasked | LoginAt::Waiting(_)) => {
                LoginStep::Ask { again: false }
            }
        }
    }
}

/// `aws.login.v1`.
pub(crate) struct AwsLogin {
    pub(crate) family: Arc<Family>,
}

impl Verb for AwsLogin {
    const NAME: &'static str = "aws.login.v1";
    type Input = NoArguments;
    type Output = Machine;
    type Class = RepeatableRead;
    type Failure = AccountsFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Ask the person to log in to the AWS session profile, then check the session.",
            "The aws View shows the session expired or missing.",
        )
        .prerequisite(
            "aws.profile configured",
            Some("Set aws.profile in config.toml."),
        )
        .example(json!({}))
    }

    /// Never called: [`Interactive::undriven`] refuses a caller outside the kernel's driver
    /// first. It refuses as that does.
    async fn run(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, AccountsFailure> {
        Err(AccountsFailure::LoginOnlyAsked)
    }
}

impl Interactive for AwsLogin {
    /// A login runs only as an interaction, which only the kernel's driver runs: a caller
    /// outside it is refused before its arguments are read, as the old handler refused it.
    fn undriven(&self) -> Option<AccountsFailure> {
        Some(AccountsFailure::LoginOnlyAsked)
    }

    async fn step(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<Machine>, AccountsFailure> {
        let reach = &self.family.reach;
        let session = reach
            .aws
            .session(reach.runner.as_ref(), reach.web.as_ref(), reach.clock.now())
            .await;
        let at = LoginAt::of(latest);
        let possible = session.state != SessionState::NotConfigured;
        match LoginStep::decide(at, session.state.valid(), possible) {
            LoginStep::Settle => {
                let mut summary = format!("The AWS session in {} is valid", session.profile);
                if let Some(until) = session.state.expires_at() {
                    summary.push_str(&format!(" until {until}"));
                }
                summary.push('.');
                let output = Machine {
                    machine: session.row(reach.contract_version),
                };
                Ok(Answer::Checked(Checked {
                    output: output.into(),
                    summary,
                }))
            }
            LoginStep::Refuse => Err(AccountsFailure::ProfileNotConfigured),
            LoginStep::Ask { again } => {
                let profile = &session.profile;
                let state = session.state.wire();
                let lead = if again {
                    format!(
                        "The login you reported left the session in {profile} {state}, so it is asked again."
                    )
                } else {
                    format!(
                        "Somewhere copies a temporary AWS session into your machines, and the session in {profile} is {state}."
                    )
                };
                Ok(Answer::Ask(InteractionRequest {
                    kind: InteractionKind::Mfa,
                    subject: format!("aws:{profile}"),
                    account: Some("aws".into()),
                    purpose: format!(
                        "{lead} Run sw aws login in a terminal: the login helper asks for your MFA code there, and Somewhere never sees it."
                    ),
                    place: Place::Terminal,
                    consumer: None,
                    secret_path: SecretPath::StaysWithTool,
                    request: Some(profile.clone()),
                    expiry: LOGIN_EXPIRY,
                    check: Some(LOGIN_CHECK),
                }))
            }
        }
    }
}

/// `gcloud.login.v1`.
pub(crate) struct GcloudLogin {
    pub(crate) family: Arc<Family>,
}

impl Verb for GcloudLogin {
    const NAME: &'static str = "gcloud.login.v1";
    type Input = NoArguments;
    type Output = Machine;
    type Class = RepeatableRead;
    type Failure = AccountsFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Ask the person to log in to Google Cloud with gcloud, then check the login.",
            "The accounts View shows the Google login missing or expired.",
        )
        .prerequisite("gcloud installed", Some("gcloud must be on PATH."))
        .example(json!({}))
    }

    /// Never called: [`Interactive::undriven`] refuses a caller outside the kernel's driver
    /// first. It refuses as that does.
    async fn run(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, AccountsFailure> {
        Err(AccountsFailure::LoginOnlyAsked)
    }
}

impl Interactive for GcloudLogin {
    /// A login runs only as an interaction, which only the kernel's driver runs: a caller
    /// outside it is refused before its arguments are read, as the old handler refused it.
    fn undriven(&self) -> Option<AccountsFailure> {
        Some(AccountsFailure::LoginOnlyAsked)
    }

    async fn step(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<Machine>, AccountsFailure> {
        let reach = &self.family.reach;
        let checked = reach.check(Service::Gcloud).await;
        let account = checked.values.get("account").map(str::to_owned);
        let installed = !matches!(&checked.state, AccountState::Missing(_));
        let signed_in = matches!(&checked.state, AccountState::Present(_));
        match LoginStep::decide(LoginAt::of(latest), signed_in, installed) {
            LoginStep::Settle => {
                let output = Machine {
                    machine: checked.row(),
                };
                let who = account.as_deref().unwrap_or("the active Google account");
                Ok(Answer::Checked(Checked {
                    output: output.into(),
                    summary: format!("Google Cloud is signed in as {who}."),
                }))
            }
            LoginStep::Refuse => Err(AccountsFailure::GcloudNotInstalled),
            LoginStep::Ask { again } => {
                let who = match &account {
                    Some(account) => format!(
                        "{account}, the Google account that owns the cloud gateway's project"
                    ),
                    None => "the Google account that owns the cloud gateway's project".into(),
                };
                let lead = if again {
                    "The sign-in you reported did not leave gcloud signed in, so it is asked again."
                } else {
                    "Somewhere starts, stops and reads the cloud gateway's machine with gcloud, which is not signed in."
                };
                Ok(Answer::Ask(InteractionRequest {
                    kind: InteractionKind::BrowserSignIn,
                    subject: "gcloud".into(),
                    account: Some(account.clone().unwrap_or_else(|| "gcloud".into())),
                    purpose: format!(
                        "{lead} Run sw accounts login gcloud in a terminal: your browser opens Google's sign-in page, where you sign in as {who}. Enter that account's password there, not your computer's."
                    ),
                    place: Place::Browser,
                    consumer: Some("gcloud".into()),
                    secret_path: SecretPath::StaysWithTool,
                    request: account,
                    expiry: LOGIN_EXPIRY,
                    check: Some(LOGIN_CHECK),
                }))
            }
        }
    }
}

/// The row an `aws` View update reads from a settled login.
pub(crate) const UPDATE_ROWS: &str = "/machine";

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    #[test]
    fn a_login_settles_only_on_its_check_and_asks_again_after_an_unborne_answer() {
        let one = AttemptNo::new(NonZeroU32::MIN);
        let answered = InteractionReply {
            attempt: one,
            request: None,
            answered: true,
            code: None,
        };
        let waiting = InteractionReply {
            answered: false,
            ..answered.clone()
        };
        assert_eq!(LoginAt::of(None), LoginAt::Unasked);
        assert_eq!(LoginAt::of(Some(&waiting)), LoginAt::Waiting(one));
        assert_eq!(LoginAt::of(Some(&answered)), LoginAt::Answered(one));
        for at in [
            LoginAt::Unasked,
            LoginAt::Waiting(one),
            LoginAt::Answered(one),
        ] {
            assert_eq!(LoginStep::decide(at, true, true), LoginStep::Settle);
            assert_eq!(LoginStep::decide(at, false, false), LoginStep::Refuse);
        }
        assert_eq!(
            LoginStep::decide(LoginAt::Unasked, false, true),
            LoginStep::Ask { again: false }
        );
        assert_eq!(
            LoginStep::decide(LoginAt::Waiting(one), false, true),
            LoginStep::Ask { again: false }
        );
        assert_eq!(
            LoginStep::decide(LoginAt::Answered(one), false, true),
            LoginStep::Ask { again: true }
        );
    }
}
