//! Pure evaluator enforcing Contract #3's destination, VPN, and provider boundaries for a
//! resolved context.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Config;
use crate::contexts::{ContextConfig, ContextVpnMode, REASON_CONTEXT_BOUNDARY_VIOLATION};

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Which kind of cross-context boundary was violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryKind {
    Destination,
    Vpn,
    Provider,
}

/// Structured error returned when an operation violates a context isolation boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{reason}: {message}")]
pub struct ContextBoundaryError {
    pub reason: &'static str,
    pub kind: BoundaryKind,
    pub context: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_context: Option<String>,
    pub message: String,
}

/// Pure evaluator enforcing Contract #3's destination, VPN, and provider boundaries for a
/// resolved context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextBoundary {
    pub context: String,
    pub config: ContextConfig,
    /// Destinations owned by other contexts (`destination -> owning_context`).
    pub owned_destinations: BTreeMap<String, String>,
}

impl ContextBoundary {
    pub fn new(context: impl Into<String>, config: ContextConfig) -> Self {
        Self {
            context: context.into(),
            config,
            owned_destinations: BTreeMap::new(),
        }
    }

    pub fn with_owned_destinations(mut self, owned_destinations: BTreeMap<String, String>) -> Self {
        self.owned_destinations = owned_destinations;
        self
    }

    /// Builds a [`ContextBoundary`] for `context` from `cfg`, returning `None` when `context`
    /// is not declared in `cfg.contexts` (e.g. legacy un-contexted mode).
    pub fn from_config(context: &str, cfg: &Config) -> Option<Self> {
        let ctx_cfg = cfg.contexts.get(context)?.clone();
        let mut owned = BTreeMap::new();
        for (other_name, other_cfg) in &cfg.contexts {
            if other_name == context {
                continue;
            }
            for dest in &other_cfg.destinations {
                owned
                    .entry(dest.clone())
                    .or_insert_with(|| other_name.clone());
            }
        }
        Some(Self {
            context: context.to_owned(),
            config: ctx_cfg,
            owned_destinations: owned,
        })
    }

    fn violation(
        &self,
        kind: BoundaryKind,
        target: &str,
        owner_context: Option<&str>,
        message: String,
    ) -> ContextBoundaryError {
        ContextBoundaryError {
            reason: REASON_CONTEXT_BOUNDARY_VIOLATION,
            kind,
            context: self.context.clone(),
            target: target.to_owned(),
            owner_context: owner_context.map(str::to_owned),
            message,
        }
    }

    /// Enforces destination / Track D2 secret isolation for `destination`.
    pub fn check_destination(&self, destination: &str) -> Result<(), ContextBoundaryError> {
        if let Some(owner) = self.owned_destinations.get(destination)
            && owner != &self.context
        {
            return Err(self.violation(
                BoundaryKind::Destination,
                destination,
                Some(owner),
                format!(
                    "context {:?} cannot access destination {destination:?} owned by context {owner:?}",
                    self.context
                ),
            ));
        }
        if !self.config.destinations.iter().any(|d| d == destination) {
            return Err(self.violation(
                BoundaryKind::Destination,
                destination,
                None,
                format!(
                    "destination {destination:?} is outside context {:?}'s destinations allowlist",
                    self.context
                ),
            ));
        }
        Ok(())
    }

    /// Enforces VPN mode and profile isolation for an optional `requested_profile`.
    pub fn check_vpn(&self, requested_profile: Option<&str>) -> Result<(), ContextBoundaryError> {
        let Some(profile) = non_empty(requested_profile) else {
            return Ok(());
        };
        if self.config.vpn.mode == ContextVpnMode::None {
            return Err(self.violation(
                BoundaryKind::Vpn,
                profile,
                None,
                format!(
                    "context {:?} has vpn.mode=none and cannot use VPN profile {profile:?}",
                    self.context
                ),
            ));
        }
        if let Some(allowed) = non_empty(self.config.vpn.profile.as_deref())
            && allowed != profile
        {
            return Err(self.violation(
                BoundaryKind::Vpn,
                profile,
                None,
                format!(
                    "context {:?} allows VPN profile {allowed:?}, not {profile:?}",
                    self.context
                ),
            ));
        }
        Ok(())
    }

    /// Enforces provider instance isolation (empty `providers` is unrestricted).
    pub fn check_provider(&self, instance_id: &str) -> Result<(), ContextBoundaryError> {
        if !self.config.providers.is_empty()
            && !self.config.providers.iter().any(|p| p == instance_id)
        {
            return Err(self.violation(
                BoundaryKind::Provider,
                instance_id,
                None,
                format!(
                    "provider instance {instance_id:?} is excluded by context {:?}'s providers list",
                    self.context
                ),
            ));
        }
        Ok(())
    }
}
