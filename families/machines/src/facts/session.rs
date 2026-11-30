//! The guest document's members this family reads, `sw.session-facts/1`; the rest is kept
//! as evidence whole. Moved from `facts.rs` unchanged.

use serde::Deserialize;

use super::FactGroup;

/// The guest document's members this family reads; the rest is kept as evidence whole.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SessionFacts {
    pub schema: String,
    #[serde(default)]
    pub identity: Identity,
    #[serde(default)]
    pub checkout: Option<Checkout>,
    #[serde(default)]
    pub toolchain: Vec<Tool>,
    #[serde(default)]
    pub components: Vec<Component>,
    #[serde(default)]
    pub database: Database,
    #[serde(default)]
    pub readiness: Vec<Probe>,
    #[serde(default)]
    pub configuration: Vec<Setting>,
    /// The groups this read collected; a companion before group selection lists none and
    /// collected identity, checkout, toolchain, listeners and database.
    #[serde(default)]
    pub groups: Vec<FactGroup>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Identity {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub boot_id: String,
    #[serde(default)]
    pub sw_version: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Checkout {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub present: bool,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub changed: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Tool {
    pub name: String,
    #[serde(default)]
    pub login_path: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Component {
    pub name: String,
    #[serde(default)]
    pub port: u32,
    #[serde(default)]
    pub running: bool,
    /// What a running component was started from against its checkout now: absent for a
    /// stopped component, the frontend, and a guest whose forge predates source records.
    #[serde(default)]
    pub source: Option<ComponentSource>,
}

/// A running component's source state: current, stale or unknown, and why it is stale.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ComponentSource {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Database {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub fetched: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Probe {
    pub component: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub status: i64,
    #[serde(default)]
    pub ready: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Setting {
    pub name: String,
    #[serde(default)]
    pub value: String,
}

impl SessionFacts {
    /// Whether the guest collected `group`.
    pub fn collected(&self, group: FactGroup) -> bool {
        if self.groups.is_empty() {
            return matches!(
                group,
                FactGroup::Identity
                    | FactGroup::Checkout
                    | FactGroup::Toolchain
                    | FactGroup::Listeners
                    | FactGroup::Database
            );
        }
        self.groups.contains(&group)
    }
}
