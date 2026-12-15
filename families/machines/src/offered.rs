//! Capabilities the machines family offers on one provider instance.

use std::collections::BTreeSet;

use sw_compute::Instance;
use sw_kernel_types::CapabilityName;

use crate::{
    CHECKPOINT, ContextOptions, GuestUpgradeOptions, INVENTORY, START, STOP, Settings, build, exec,
    facts, fork, forward, guest_upgrade, lifecycle, provisioning, recipe_verb, revert,
    service_verbs, transfer_verbs, url,
};

/// The capabilities the family serves on `instance`, in the order placement and the
/// `providers` View list them: those of its verbs, in the verbs' order, then those of the
/// lifecycle program the composition root gave it, then the managed guest reads and runs where
/// the root says managed guests live. The composition root writes them, with every other
/// family's, to the instance's capabilities.
pub fn offered(instance: &Instance, settings: &Settings) -> Vec<CapabilityName> {
    offered_with_context(instance, settings, &ContextOptions::default())
}

/// Capabilities offered on `instance`, parameterized by [`ContextOptions`].
pub fn offered_with_context(
    instance: &Instance,
    settings: &Settings,
    context: &ContextOptions,
) -> Vec<CapabilityName> {
    offered_with_guest_upgrade(instance, settings, context, &GuestUpgradeOptions::default())
}

/// Capabilities offered on `instance`, parameterized by [`ContextOptions`] and
/// [`GuestUpgradeOptions`].
pub fn offered_with_guest_upgrade(
    instance: &Instance,
    settings: &Settings,
    context: &ContextOptions,
    guest: &GuestUpgradeOptions,
) -> Vec<CapabilityName> {
    let provisioning = provisioning::Provisioning::of(
        instance,
        settings.programs.get(&instance.id),
        settings.profiles.get(&instance.id),
        settings.channels_for(instance),
    );
    let (verbs, profiled) = match &provisioning {
        provisioning::Provisioning::Verbs(v) => (true, v.profile.is_some()),
        _ => (false, false),
    };
    let mut out: Vec<&str> = Vec::new();
    if instance.inventory.is_some() {
        out.push(INVENTORY);
        out.push(forward::FORWARD);
        out.push(url::URL);
    }
    if instance.executor.is_some() {
        out.push(exec::EXEC);
        out.extend([
            service_verbs::ENSURE,
            service_verbs::INSPECT,
            service_verbs::STOP,
            service_verbs::READY,
        ]);
        if context.recipe_runner {
            out.push(recipe_verb::RUN);
        }
        if guest.guest_upgrade {
            out.push(guest_upgrade::UPGRADE);
        }
    }
    if verbs && !profiled {
        out.push(lifecycle::CREATE);
    }
    if instance.lifecycle.is_some() {
        out.extend([START, STOP]);
        if instance.captures.is_some() {
            out.push(CHECKPOINT);
            if instance.inventory.is_some() {
                out.push(revert::REVERT);
            }
        }
    }
    let program = matches!(provisioning, provisioning::Provisioning::Program(_));
    let restores = program
        && provisioning::Provisioning::restores(instance, settings.channels_for(instance))
            .is_some();
    if verbs && !profiled {
        out.push(lifecycle::DELETE);
    }
    if (verbs || restores)
        && instance.captures.is_some()
        && instance.executor.is_some()
        && (!settings.managed_guests.contains(&instance.id)
            || settings.channels_for(instance).is_some())
    {
        out.push(fork::FORK);
    }
    if program || profiled {
        out.extend([
            lifecycle::CREATE,
            lifecycle::PROVISION,
            lifecycle::REFRESH,
            lifecycle::DELETE,
        ]);
    }
    if instance.executor.is_some() && settings.managed_guests.contains(&instance.id) {
        out.extend([
            facts::FACTS,
            build::PLAN,
            build::RECORDS,
            build::RUN,
            build::TEST,
        ]);
    }
    if instance.file_transfer.is_some() {
        out.extend([
            transfer_verbs::TRANSFER_PLAN,
            transfer_verbs::TRANSFER,
            transfer_verbs::TRANSFER_RESUME,
        ]);
    }
    let mut seen = BTreeSet::new();
    out.into_iter()
        .filter(|c| seen.insert(*c))
        .filter_map(|c| CapabilityName::new(c).ok())
        .collect()
}
