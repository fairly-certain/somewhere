//! The two reads: `accounts.observe.v1` checks every account into the `accounts` View, and
//! `aws.session.observe.v1` verifies the session into the `aws` View. Each result holds the
//! whole of its source's rows, so a row the source no longer returns leaves the View.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb};

use crate::aws::SessionState;
use crate::failure::AccountsFailure;
use crate::output::{Accounts, Sessions};
use crate::{ADAPTER, Family};

/// `accounts.observe.v1`.
pub(crate) struct ObserveAccounts {
    pub(crate) family: Arc<Family>,
}

impl Verb for ObserveAccounts {
    const NAME: &'static str = "accounts.observe.v1";
    type Input = NoArguments;
    type Output = Accounts;
    type Class = RepeatableRead;
    type Failure = AccountsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Check every account Somewhere uses, GitLab, Jenkins and the rest, into the accounts View.",
            "Never directly: the daemon reads it on its schedule; read sw://views/accounts.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Accounts>, AccountsFailure> {
        let reach = &self.family.reach;
        let checked = reach.all().await;
        let ok = checked.iter().filter(|c| c.state.wire() == "ok").count();
        let total = checked.len();
        let states: Map<String, Value> = checked
            .iter()
            .map(|c| (c.service.id().to_owned(), json!(c.state.wire())))
            .collect();
        let output = Accounts {
            source: ADAPTER,
            store: reach.store.name(),
            accounts: checked.iter().map(|c| c.row()).collect(),
        };
        let native = json!({"store": reach.store.name(), "states": states});
        Ok(Ran::new(
            output,
            native,
            format!("{ok} of {total} accounts are ok."),
        ))
    }
}

/// `aws.session.observe.v1`.
pub(crate) struct ObserveSession {
    pub(crate) family: Arc<Family>,
}

impl Verb for ObserveSession {
    const NAME: &'static str = "aws.session.observe.v1";
    type Input = NoArguments;
    type Output = Sessions;
    type Class = RepeatableRead;
    type Failure = AccountsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read the AWS session profile's state through AWS STS into the aws View.",
            "Never directly: the daemon reads it on its schedule; read sw://views/aws.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Sessions>, AccountsFailure> {
        let reach = &self.family.reach;
        let session = reach
            .aws
            .session(reach.runner.as_ref(), reach.web.as_ref(), reach.clock.now())
            .await;
        let row = session.row(reach.contract_version);
        // What a notification of an expiring session reads, as Go's read recorded it.
        let mut expiry = json!({
            "profile": session.profile,
            "state": session.state.wire(),
            "expiring": matches!(session.state, SessionState::Expiring { .. }),
        });
        if let Some(at) = session.state.expires_at() {
            expiry["expires_at"] = json!(at.to_string());
        }
        let output = Sessions {
            source: format!("aws/{}", session.profile),
            sessions: vec![row],
            expiry: vec![expiry],
        };
        let native = json!({"profile": session.profile, "state": session.state.wire()});
        let summary = format!(
            "The AWS session in {} is {}.",
            if session.profile.is_empty() {
                "no profile"
            } else {
                &session.profile
            },
            session.state.wire()
        );
        Ok(Ran::new(output, native, summary))
    }
}
