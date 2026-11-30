//! What a caller states of compute it wants placed: the contract's `PlacementRequirements`.
//! Only memory is required; every member left out is no constraint. Closed sets are enums,
//! so a requirement the plan cannot evaluate is refused when it is read, never judged as
//! nothing.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_compute::{Isolation, Persistence};
use sw_kernel_types::{CapabilityName, Code, DaemonId, Refusal};
use sw_verb::schemars::JsonSchema;

use crate::reason;

/// A guest architecture, as Go names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    Amd64,
    Arm64,
}

impl Architecture {
    pub fn as_str(self) -> &'static str {
        match self {
            Architecture::Amd64 => "amd64",
            Architecture::Arm64 => "arm64",
        }
    }
}

/// The least isolation asked for. A micro VM counts as a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum IsolationAsked {
    Process,
    Container,
    Vm,
    Microvm,
}

impl IsolationAsked {
    /// The weakest isolation that meets the ask.
    pub fn least(self) -> Isolation {
        match self {
            IsolationAsked::Process => Isolation::Process,
            IsolationAsked::Container => Isolation::Container,
            IsolationAsked::Vm | IsolationAsked::Microvm => Isolation::Vm,
        }
    }
}

/// Whose instances a plan may select: this daemon's, every enrolled daemon's, or one
/// daemon's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Locality {
    Local,
    Fleet,
    Daemon(DaemonId),
}

impl TryFrom<String> for Locality {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        match text.as_str() {
            "local" => Ok(Locality::Local),
            "fleet" => Ok(Locality::Fleet),
            other => other
                .parse()
                .map(Locality::Daemon)
                .map_err(|_| format!("locality is local, fleet or a daemon ID, not {other:?}")),
        }
    }
}

impl From<Locality> for String {
    fn from(locality: Locality) -> String {
        match locality {
            Locality::Local => "local".into(),
            Locality::Fleet => "fleet".into(),
            Locality::Daemon(id) => id.to_string(),
        }
    }
}

/// Geographic data-residency zone asked for by a placement plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum ResidencyAsked {
    Local,
    Eu,
    Us,
    Ch,
    Uk,
    Ap,
}

impl ResidencyAsked {
    pub fn as_str(self) -> &'static str {
        match self {
            ResidencyAsked::Local => "local",
            ResidencyAsked::Eu => "eu",
            ResidencyAsked::Us => "us",
            ResidencyAsked::Ch => "ch",
            ResidencyAsked::Uk => "uk",
            ResidencyAsked::Ap => "ap",
        }
    }

    pub fn into_residency(self) -> sw_compute::DataResidency {
        match self {
            ResidencyAsked::Local => sw_compute::DataResidency::Local,
            ResidencyAsked::Eu => sw_compute::DataResidency::Eu,
            ResidencyAsked::Us => sw_compute::DataResidency::Us,
            ResidencyAsked::Ch => sw_compute::DataResidency::Ch,
            ResidencyAsked::Uk => sw_compute::DataResidency::Uk,
            ResidencyAsked::Ap => sw_compute::DataResidency::Ap,
        }
    }
}

/// Legal jurisdiction asked for by a placement plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum JurisdictionAsked {
    Local,
    EuSovereign,
    UsEntity,
    ChSovereign,
    UkEntity,
}

impl JurisdictionAsked {
    pub fn as_str(self) -> &'static str {
        match self {
            JurisdictionAsked::Local => "local",
            JurisdictionAsked::EuSovereign => "eu_sovereign",
            JurisdictionAsked::UsEntity => "us_entity",
            JurisdictionAsked::ChSovereign => "ch_sovereign",
            JurisdictionAsked::UkEntity => "uk_entity",
        }
    }

    pub fn into_jurisdiction(self) -> sw_compute::DataJurisdiction {
        match self {
            JurisdictionAsked::Local => sw_compute::DataJurisdiction::Local,
            JurisdictionAsked::EuSovereign => sw_compute::DataJurisdiction::EuSovereign,
            JurisdictionAsked::UsEntity => sw_compute::DataJurisdiction::UsEntity,
            JurisdictionAsked::ChSovereign => sw_compute::DataJurisdiction::ChSovereign,
            JurisdictionAsked::UkEntity => sw_compute::DataJurisdiction::UkEntity,
        }
    }
}

/// Workload execution profile used to rank warm startup latency vs idle cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum WorkloadShape {
    BurstCpu,
    Interactive,
    LongBuild,
    Fanout,
}

impl WorkloadShape {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkloadShape::BurstCpu => "burst_cpu",
            WorkloadShape::Interactive => "interactive",
            WorkloadShape::LongBuild => "long_build",
            WorkloadShape::Fanout => "fanout",
        }
    }
}

/// The requirements a plan judges every instance against. Its schema is
/// `placement.plan.v1`'s input. Its Rust name is part of a refusal a client reads: serde
/// names the struct ("invalid type: null, expected struct Requirements"), and that text is
/// the SW_REQUEST_PLACEMENT message (tests/failures.json).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub struct Requirements {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Architecture")]
    pub architecture: Option<Architecture>,
    #[schemars(schema_with = "crate::schema::positive")]
    pub memory_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::persistence")]
    pub persistence: Option<Persistence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "IsolationAsked")]
    pub isolation: Option<IsolationAsked>,
    /// Capability versions the instance must serve.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// The providers allowed: instance IDs, kinds, or `<owner>/<instance>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::string")]
    pub locality: Option<Locality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::budget")]
    pub budget_per_hour: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "ResidencyAsked")]
    pub residency: Option<ResidencyAsked>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "JurisdictionAsked")]
    pub jurisdiction: Option<JurisdictionAsked>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::string")]
    pub region: Option<String>,
    /// Required workload or sealed-snapshot tags every accepted candidate must carry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Workload execution profile used to rank warm latency vs idle cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "WorkloadShape")]
    pub workload_shape: Option<WorkloadShape>,
    /// Prefer healthy included_pool remote compute even when the local host is quiet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_remote: Option<bool>,
    /// Allow pay-as-you-go cloud instances when local and included_pool cannot serve the workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_payg: Option<bool>,
}

/// Requirements a plan cannot evaluate, as the plan route answers them: 400.
pub fn unreadable(message: impl Into<String>) -> Refusal {
    Refusal::new(Code::Failed, reason::SW_REQUEST_PLACEMENT, message).with_hint(
        "State memory_mib, a positive number of MiB, and only the members PlacementRequirements names; sw://views/registry?capability=placement.plan.v1 shows an example.",
    )
}

impl Requirements {
    /// The requirements `value` states, refused when a plan cannot evaluate them.
    pub fn read(value: Value) -> Result<Requirements, Refusal> {
        let r: Requirements = serde_json::from_value(value)
            .map_err(|e| unreadable(format!("the requirements do not read: {e}")))?;
        r.check()?;
        Ok(r)
    }

    /// Refuses requirements a plan cannot evaluate.
    pub fn check(&self) -> Result<(), Refusal> {
        if self.memory_mib == 0 {
            return Err(unreadable(
                "the requirements need memory_mib, a positive number of MiB",
            ));
        }
        if let Some(budget) = self.budget_per_hour
            && !(budget.is_finite() && budget >= 0.0)
        {
            return Err(unreadable("budget_per_hour is a number of zero or more"));
        }
        for capability in &self.capabilities {
            CapabilityName::new(capability.clone())
                .map_err(|_| unreadable(format!("{capability:?} is not a capability version")))?;
        }
        if let Some(region) = &self.region
            && region.trim().is_empty()
        {
            return Err(unreadable("region must be a non-empty region slug"));
        }
        for tag in &self.tags {
            if tag.trim().is_empty() {
                return Err(unreadable("tags must be non-empty tag strings"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_memory_is_required_and_a_closed_set_refuses_what_it_does_not_name() {
        let r = Requirements::read(json!({"memory_mib": 2048})).expect("memory alone");
        assert_eq!(r.memory_mib, 2048);
        assert_eq!(
            serde_json::to_value(&r).expect("serialises"),
            json!({"memory_mib": 2048})
        );
        for bad in [
            json!({}),
            json!({"memory_mib": 0}),
            json!({"memory_mib": 1, "architecture": "riscv64"}),
            json!({"memory_mib": 1, "isolation": "jail"}),
            json!({"memory_mib": 1, "locality": "elsewhere"}),
            json!({"memory_mib": 1, "budget_per_hour": -1.0}),
            json!({"memory_mib": 1, "capabilities": ["start"]}),
            json!({"memory_mib": 1, "colour": "blue"}),
        ] {
            let refused = Requirements::read(bad.clone()).expect_err("refused");
            assert_eq!(refused.reason, reason::SW_REQUEST_PLACEMENT, "{bad}");
        }
        let fleet = Requirements::read(
            json!({"memory_mib": 1, "locality": "fleet", "isolation": "microvm"}),
        )
        .expect("fleet");
        assert_eq!(fleet.locality, Some(Locality::Fleet));
        assert_eq!(
            fleet.isolation.map(IsolationAsked::least),
            Some(Isolation::Vm)
        );
    }
}
