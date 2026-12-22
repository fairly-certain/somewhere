//! `vpn.profile.log.v1`: what the VPN engine said during a profile's recent connection attempts.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::EffectCall;
use sw_verb::schema::{array, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::VpnFailure;
use crate::profile_store::{ProfileIdArguments, validate_profile_id};
use crate::profile_verbs::require_store;
use crate::{ADAPTER, Family, RegisterError};

/// Newest lines kept in an answer, so it stays readable and within an Operation's inline budget.
const MAX_LINES: usize = 150;

/// One line the VPN engine wrote, with credentials already removed by the engine's host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionLogLine {
    #[serde(default)]
    pub at: String,
    /// `info`, `warning` or `error`.
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileLog {
    pub(crate) id: String,
    #[schemars(schema_with = "array")]
    pub(crate) lines: Vec<ConnectionLogLine>,
}

/// `vpn.profile.log.v1`.
pub(crate) struct ReadProfileLog {
    pub(crate) family: Arc<Family>,
}

impl Verb for ReadProfileLog {
    const NAME: &'static str = "vpn.profile.log.v1";
    type Input = ProfileIdArguments;
    type Output = ProfileLog;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read the VPN engine's recent connection log for one profile, with credentials removed.",
            "A VPN will not connect and the profile's problem and next action do not explain why.",
        )
        .prerequisite("the named VPN profile is configured in the vpn View", None)
        .example(json!({"id": "work"}))
        .arguments(&[("id", "VPN profile ID whose log to read.")])
    }

    async fn run(
        &self,
        args: ProfileIdArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfileLog>, VpnFailure> {
        let id = validate_profile_id(&args.id).map_err(VpnFailure::RuleArguments)?;
        let mut lines = require_store(&self.family)?
            .connection_log(&id)
            .await
            .map_err(VpnFailure::Control)?;
        lines.drain(..lines.len().saturating_sub(MAX_LINES));
        let summary = if lines.is_empty() {
            format!("VPN profile {id} has no connection log since the VPN helper started.")
        } else {
            format!(
                "{} line(s) from VPN profile {id}'s connection log",
                lines.len()
            )
        };
        let native = json!({"lines": lines.len()});
        Ok(Ran::new(ProfileLog { id, lines }, native, summary))
    }
}

pub(crate) fn register_log(
    composer: &mut Composer,
    family: &Arc<Family>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            ReadProfileLog {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(15);
            o.publishes = vec!["operation".into()];
        }),
    )?);
    Ok(())
}
