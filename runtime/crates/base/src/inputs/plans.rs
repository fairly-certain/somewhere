//! Build plans, data preparation plans, slice receipts, and refresh target types.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::{CoreError, CoreResult};

use super::{InputDeliveryMode, ProvisionPack};
use crate::{
    is_global_unicast_ipv4, is_guest_user, is_id32, is_platform, is_positive_u64_str,
    is_safe_kernel_release, is_sha256_hex, is_url_host,
};

pub const SCHEMA_DEPENDENCY_POLICY: &str = "selected-namespace-dependencies-v1";
pub const DATA_SELECTION_POLICY: &str = "somewhere-data-plan-v1";

/// Target builder identity bound to a [`BaseBuildPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTarget {
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub guest_user: String,
    pub guest_machine_id: String,
    pub kernel_release: String,
    pub url_host: String,
    pub host_alias: String,
}

impl BuildTarget {
    pub fn validate(&self) -> CoreResult<()> {
        if !is_id32(&self.machine_id)
            || !is_id32(&self.root_id)
            || !is_id32(&self.guest_machine_id)
            || !is_positive_u64_str(&self.root_guid)
            || !is_guest_user(&self.guest_user)
            || !is_safe_kernel_release(&self.kernel_release)
            || !is_url_host(&self.url_host)
            || !is_global_unicast_ipv4(&self.host_alias)
        {
            return Err(CoreError::invalid(
                "SW_BASE_BUILD_TARGET",
                "invalid base build target identity",
            ));
        }
        Ok(())
    }
}

/// Network routing policy frozen in a [`BaseBuildPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildNetwork {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_address: Option<String>,
}

impl BuildNetwork {
    pub fn validate(&self) -> CoreResult<()> {
        match self.mode.as_str() {
            "direct" if self.socks_port.is_none() && self.registry_address.is_none() => Ok(()),
            "forward" => {
                let port = self.socks_port.unwrap_or(0);
                let addr = self.registry_address.as_deref().unwrap_or("");
                if port == 0 || !is_global_unicast_ipv4(addr) {
                    return Err(CoreError::invalid(
                        "SW_BASE_BUILD_NETWORK",
                        "forward network requires non-zero socks_port and IPv4 registry_address",
                    ));
                }
                Ok(())
            }
            _ => Err(CoreError::invalid(
                "SW_BASE_BUILD_NETWORK",
                "invalid base build network route",
            )),
        }
    }
}

/// Deterministic public build plan (`baseinputs.BuildPlan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseBuildPlan {
    pub schema: u32,
    pub inputs_sha256: String,
    pub target: BuildTarget,
    pub platform: String,
    pub companion_sha256: String,
    pub guest_settings: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<BuildNetwork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<ProvisionPack>,
}

impl BaseBuildPlan {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_sha256_hex(&self.inputs_sha256)
            || !is_sha256_hex(&self.companion_sha256)
            || !is_platform(&self.platform)
        {
            return Err(CoreError::invalid(
                "SW_BASE_BUILD_PLAN",
                "invalid base build plan schema, digests, or platform",
            ));
        }
        self.target.validate()?;
        if let Some(network) = &self.network {
            network.validate()?;
        }
        if let Some(pack) = &self.pack {
            pack.validate()?;
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> CoreResult<Vec<u8>> {
        self.validate()?;
        let mut raw = serde_json::to_vec_pretty(self)?;
        raw.push(b'\n');
        Ok(raw)
    }

    pub fn digest(&self) -> CoreResult<String> {
        Ok(sha256_hex(&self.canonical_json()?))
    }
}

/// Inputs required to construct a [`BaseDataPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseDataInputs {
    pub schema: u32,
    pub build_plan_sha256: String,
    pub build_result_sha256: String,
    pub companion_sha256: String,
    pub database_host: String,
    pub database_port: u16,
    pub local_database_host: String,
    pub local_database_port: u16,
    pub local_database_name: String,
    pub remote_database_name: String,
    pub selection_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_policy: Option<String>,
    #[serde(default)]
    pub delivery_mode: InputDeliveryMode,
}

impl BaseDataInputs {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_sha256_hex(&self.build_plan_sha256)
            || !is_sha256_hex(&self.build_result_sha256)
            || !is_sha256_hex(&self.companion_sha256)
            || self.database_host.trim().is_empty()
            || self.database_port == 0
            || self.local_database_port == 0
            || self.selection_policy != DATA_SELECTION_POLICY
        {
            return Err(CoreError::invalid(
                "SW_BASE_DATA_INPUTS",
                "invalid base data inputs",
            ));
        }
        if let Some(policy) = &self.schema_policy
            && policy != SCHEMA_DEPENDENCY_POLICY
        {
            return Err(CoreError::invalid(
                "SW_BASE_SCHEMA_POLICY",
                format!("unsupported data schema policy {policy:?}"),
            ));
        }
        validate_loopback_database_target(
            &self.local_database_host,
            &self.database_host,
            self.local_database_port,
            self.database_port,
            &self.local_database_name,
            &self.remote_database_name,
        )
    }
}

/// Deterministic data preparation plan (`baseinputs.PreparedData`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseDataPlan {
    pub schema: u32,
    pub inputs: BaseDataInputs,
    pub plan_sha256: String,
}

impl BaseDataPlan {
    pub fn new(inputs: BaseDataInputs) -> CoreResult<Self> {
        inputs.validate()?;
        let mut raw = serde_json::to_vec_pretty(&inputs)?;
        raw.push(b'\n');
        Ok(Self {
            schema: 1,
            inputs,
            plan_sha256: sha256_hex(&raw),
        })
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1 || !is_sha256_hex(&self.plan_sha256) {
            return Err(CoreError::invalid(
                "SW_BASE_DATA_PLAN",
                "invalid base data plan schema or digest",
            ));
        }
        self.inputs.validate()?;
        let mut raw = serde_json::to_vec_pretty(&self.inputs)?;
        raw.push(b'\n');
        let actual = sha256_hex(&raw);
        if actual != self.plan_sha256 {
            return Err(CoreError::invalid(
                "SW_BASE_DATA_PLAN_TAMPERED",
                "base data plan digest differs from its inputs",
            ));
        }
        Ok(())
    }
}

/// Filtered DDL schema snapshot identity (`baseinputs.DataSchemaSnapshot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataSchemaSnapshot {
    pub sha256: String,
    pub namespaces: Vec<String>,
}

/// Table observation inside a data slice receipt (`baseinputs.DataTableResult`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataTableResult {
    pub table: String,
    pub mode: String,
    pub before: i64,
    pub after: i64,
    pub added: i64,
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Full-slice fetch receipt (`baseinputs.DataFetchResult`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFetchResult {
    pub tenant: u32,
    pub since: String,
    pub fetched: Timestamp,
    pub tables: Vec<DataTableResult>,
}

/// Build receipt for incremental refresh planning (`baseinputs.BuildReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildReceipt {
    pub target: String,
    pub fingerprint: String,
    pub outcome: String,
    pub output: String,
}

/// Refresh build target (`baseinputs.RefreshTarget`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTarget {
    pub name: String,
    pub repository: String,
    #[serde(default)]
    pub libraries: Vec<String>,
    pub command: String,
    pub outputs: Vec<String>,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub always_select: bool,
}

/// Ensures local DB reset targets loopback and never matches the remote DB endpoint.
pub fn validate_loopback_database_target(
    local_host: &str,
    remote_host: &str,
    local_port: u16,
    remote_port: u16,
    local_db: &str,
    remote_db: &str,
) -> CoreResult<()> {
    if !is_loopback_host(local_host) {
        return Err(CoreError::invalid(
            "SW_BASE_DB_HOST",
            "database reset requires a loopback local database host",
        ));
    }
    if is_loopback_host(remote_host) && local_port == remote_port && local_db == remote_db {
        return Err(CoreError::invalid(
            "SW_BASE_DB_COLLISION",
            "database reset target matches the configured remote database",
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(norm.as_str(), "localhost" | "127.0.0.1" | "::1")
}
