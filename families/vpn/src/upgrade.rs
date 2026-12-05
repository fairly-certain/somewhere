//! `vpn.gateway.upgrade.v1`: replaces the cloud gateway's daemon with the build at a path on
//! this host, keeping the work VPN up, only when that build is newer than the running one,
//! so the same Intent run again keeps the daemon it installed. It is a person's idempotent
//! write that the shipped default layer asks about. It holds the `vpn-rules` workflow Lease,
//! since a rule change also reconfigures `sw-vpnd`, and the family's
//! [`crate::state::Activity::Upgrading`] while it runs. The comparison of builds and the copy
//! over Tailscale SSH are the CLI's, which reads the offered build from the binary; how it
//! ended is [`Upgraded`].

use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::Family;
use crate::failure::VpnFailure;
use crate::input::UpgradeArguments;
use crate::output::Machine;
use crate::placement::Placement;
use crate::state::Activity;

/// How an upgrade the CLI ran ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upgraded {
    /// The new daemon runs the gateway's DNS, proxy and page.
    Replaced,
    /// The offered build was not newer, so the running daemon was kept.
    Kept,
}

impl Upgraded {
    fn of(result: &Value) -> Upgraded {
        if result.get("upgraded") == Some(&Value::Bool(true)) {
            Upgraded::Replaced
        } else {
            Upgraded::Kept
        }
    }
}

/// The binary: an absolute, clean path on the daemon's host.
fn binary(path: String) -> Result<String, VpnFailure> {
    let clean = path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| part == "." || part == "..");
    if clean {
        Ok(path)
    } else {
        Err(VpnFailure::Binary(path))
    }
}

/// `vpn.gateway.upgrade.v1`.
pub(crate) struct Upgrade {
    pub(crate) family: Arc<Family>,
}

impl Verb for Upgrade {
    const NAME: &'static str = "vpn.gateway.upgrade.v1";
    type Input = UpgradeArguments;
    type Output = Machine;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Replace the cloud gateway's daemon with a newer build, keeping the work VPN up.",
            "The person asked to upgrade the cloud gateway, or it reports an incompatible contract.",
        )
        .avoid_when(
            "The person has not approved it; a build that is not newer is kept as it is.",
        )
        .prerequisite(
            "cloud gateway configured",
            Some("Read sw://views/vpn; requires remote placement."),
        )
        .example(json!({"binary": "/Users/m/sw-vpnd-linux-amd64"}))
        .arguments(&[(
            "binary",
            "The new sw-vpnd build: an absolute, clean path on the daemon's host.",
        )])
    }

    async fn run(
        &self,
        input: UpgradeArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, VpnFailure> {
        let binary = binary(input.binary)?;
        let family = &self.family;
        let reach = &family.reach;
        if reach.placement != Placement::Remote {
            return Err(VpnFailure::UpgradeOnlyCloud);
        }
        let Some(steps) = &reach.steps else {
            return Err(VpnFailure::UpgradeUnavailable(
                crate::host::StepError::Absent("gateway upgrade".into()),
            ));
        };
        let in_flight = family
            .known
            .begin(Activity::Upgrading)
            .map_err(VpnFailure::Busy)?;
        let result = steps.upgrade(&binary).await;
        drop(in_flight);
        let result = result.map_err(VpnFailure::Upgrade)?;
        let upgraded = Upgraded::of(&result);
        let summary = result
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or(match upgraded {
                Upgraded::Replaced => "The gateway daemon was replaced.",
                Upgraded::Kept => "The running gateway daemon was kept.",
            })
            .to_owned();
        Ok(Ran::new(
            Machine { machine: result },
            json!({"binary": binary, "upgraded": upgraded == Upgraded::Replaced}),
            summary,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_binary_is_an_absolute_clean_path_and_the_result_says_how_it_ended() {
        assert!(binary("/Users/m/sw-vpnd-linux-amd64".into()).is_ok());
        for bad in ["relative/sw-vpnd", "/a/../b", "/a//b", "/a/", ""] {
            assert!(binary(bad.into()).is_err(), "{bad}");
        }
        assert_eq!(Upgraded::of(&json!({"upgraded": true})), Upgraded::Replaced);
        assert_eq!(Upgraded::of(&json!({"upgraded": false})), Upgraded::Kept);
    }
}
