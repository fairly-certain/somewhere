//! `vpn.profiles.discover.v1`: scans common local VPN client directories (Viscosity,
//! Tunnelblick, OpenVPN Connect, OpenVPN, WireGuard, Downloads) for importable VPN configs.
//! Pure discovery types and helpers live in [`sw_vpn_types::profile_discover`].

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::EffectCall;
use sw_verb::schema::{array, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::VpnFailure;
use crate::{ADAPTER, Family, RegisterError};

pub use sw_vpn_types::profile_discover::*;

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfilesDiscovered {
    #[schemars(schema_with = "array")]
    pub(crate) discovered: Vec<DiscoveredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) scanned_locations: Vec<String>,
}

/// `vpn.profiles.discover.v1`: scans common local VPN client directories (Viscosity,
/// Tunnelblick, OpenVPN Connect, OpenVPN, WireGuard, Downloads) for importable VPN configs.
pub(crate) struct DiscoverProfiles {
    pub(crate) family: Arc<Family>,
}

impl Verb for DiscoverProfiles {
    const NAME: &'static str = "vpn.profiles.discover.v1";
    type Input = NoArguments;
    type Output = ProfilesDiscovered;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Scan common local VPN client locations (Viscosity, Tunnelblick, OpenVPN, WireGuard) for importable configs.",
            "Discover existing VPN profiles on this host before importing them via vpn.profile.upsert.v1.",
        )
        .prerequisite("host VPN client config directories are readable", None)
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfilesDiscovered>, VpnFailure> {
        let store = self.family.reach.profile_store.as_ref().ok_or_else(|| {
            VpnFailure::Control("multi-VPN profile store is not configured".into())
        })?;
        let (discovered, scanned_locations) =
            store.discover().await.map_err(VpnFailure::Control)?;
        let summary = format!(
            "Found {} importable VPN config(s) across {} location(s)",
            discovered.len(),
            scanned_locations.len()
        );
        let native = json!({
            "count": discovered.len(),
            "scanned": scanned_locations.len(),
        });
        Ok(Ran::new(
            ProfilesDiscovered {
                discovered,
                scanned_locations,
            },
            native,
            summary,
        ))
    }
}

pub(crate) fn register_discover(
    composer: &mut Composer,
    family: &Arc<Family>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            DiscoverProfiles {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(20);
            o.publishes = vec!["operation".into()];
        }),
    )?);
    Ok(())
}
