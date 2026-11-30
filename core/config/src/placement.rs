//! Placement terms and `placement.host_pressure` configuration for `forge.yaml`.

use serde::{Deserialize, Serialize};

use crate::ConfigError;

/// What an instance costs per hour, when known.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    pub per_hour: f64,
    pub currency: String,
}

/// What placement may spend on an instance, its price, and optional data-locality terms.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementTerms {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<Cost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_action: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub catalog_only: bool,
}

/// Optional `placement.host_pressure` threshold overrides in `forge.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPressureConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturated_cpu_load_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moderate_cpu_load_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturated_exit_cpu_load_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturated_mem_available_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moderate_mem_available_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturated_heavy_jobs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moderate_heavy_jobs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_seconds: Option<u64>,
}

/// Optional `placement.allowance` person-level default compute guardrails in `forge.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeAllowanceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_usd_per_run: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_usd_per_day: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_sandboxes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lease_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_cost_classes: Vec<String>,
}

/// `placement`: optional host-pressure, allowance, and routing configuration owned by `forged`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pressure: Option<HostPressureConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance: Option<ComputeAllowanceConfig>,
}

impl PlacementConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(hp) = &self.host_pressure {
            for (field, val) in [
                ("saturated_cpu_load_ratio", hp.saturated_cpu_load_ratio),
                ("moderate_cpu_load_ratio", hp.moderate_cpu_load_ratio),
                (
                    "saturated_exit_cpu_load_ratio",
                    hp.saturated_exit_cpu_load_ratio,
                ),
            ] {
                if let Some(v) = val
                    && (!v.is_finite() || v < 0.0)
                {
                    return Err(ConfigError::validation(format!(
                        "placement.host_pressure.{field} must be finite and >= 0.0"
                    )));
                }
            }
            if let (Some(mod_r), Some(sat_r)) =
                (hp.moderate_cpu_load_ratio, hp.saturated_cpu_load_ratio)
                && mod_r > sat_r
            {
                return Err(ConfigError::validation(
                    "placement.host_pressure.moderate_cpu_load_ratio must be <= saturated_cpu_load_ratio"
                        .into(),
                ));
            }
            if let (Some(exit_r), Some(sat_r)) = (
                hp.saturated_exit_cpu_load_ratio,
                hp.saturated_cpu_load_ratio,
            ) && exit_r > sat_r
            {
                return Err(ConfigError::validation(
                    "placement.host_pressure.saturated_exit_cpu_load_ratio must be <= saturated_cpu_load_ratio"
                        .into(),
                ));
            }
            if hp.cache_ttl_seconds == Some(0) {
                return Err(ConfigError::validation(
                    "placement.host_pressure.cache_ttl_seconds must be at least 1".into(),
                ));
            }
        }
        if let Some(al) = &self.allowance {
            for (field, val) in [
                ("max_usd_per_run", al.max_usd_per_run),
                ("max_usd_per_day", al.max_usd_per_day),
            ] {
                if let Some(v) = val
                    && (!v.is_finite() || v < 0.0)
                {
                    return Err(ConfigError::validation(format!(
                        "placement.allowance.{field} must be finite and >= 0.0"
                    )));
                }
            }
            if al.max_lease_seconds == Some(0) {
                return Err(ConfigError::validation(
                    "placement.allowance.max_lease_seconds must be at least 1".into(),
                ));
            }
            for cls in &al.allowed_cost_classes {
                if !matches!(cls.as_str(), "local_free" | "included_pool" | "payg") {
                    return Err(ConfigError::validation(format!(
                        "placement.allowance.allowed_cost_classes: unknown billing model {cls:?}"
                    )));
                }
            }
        }
        Ok(())
    }
}
