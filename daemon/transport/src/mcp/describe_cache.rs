//! In-memory capability descriptor resolution for MCP `tools/list`. Compiled registry
//! entries and kernel Operation Intents resolve without sending any message to the driver
//! thread; only dynamic bundle or delegated run capabilities fall back to `daemon.describe()`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use sw_core::Daemon;
use sw_kernel::CapabilityName;
use sw_kernel::describe::Describe;

pub(super) fn waiting_on_person(record: &sw_kernel::Operation) -> bool {
    record
        .waiting
        .as_ref()
        .is_some_and(|w| w.ask.is_some() || w.interaction.is_some())
}

/// Resolves descriptors locally from `daemon.registry()` and cached kernel Operation Intents,
/// returning `(resolved, missing)` where `missing` must be fetched via `daemon.describe()`.
pub(super) fn resolve_local(
    daemon: &Daemon,
    names: Vec<String>,
) -> (BTreeMap<String, Describe>, Vec<String>) {
    static KERNEL_INTENTS: OnceLock<BTreeMap<&'static str, Describe>> = OnceLock::new();
    let kernel_intents = KERNEL_INTENTS.get_or_init(|| {
        sw_kernel::describe::operation_intents()
            .map(|list| list.into_iter().map(|(name, _, d)| (name, d)).collect())
            .unwrap_or_default()
    });
    let registry = daemon.registry();
    let mut out = BTreeMap::new();
    let mut missing = Vec::new();
    for name in names {
        if let Ok(cap) = CapabilityName::new(&name)
            && let Some(decl) = registry.get(&cap)
        {
            out.insert(name, decl.describe.clone());
        } else if let Some(d) = kernel_intents.get(name.as_str()) {
            out.insert(name, d.clone());
        } else {
            missing.push(name);
        }
    }
    (out, missing)
}
