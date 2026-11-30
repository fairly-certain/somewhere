//! Strict, scoped models for checked conditions, role offers, and declarative recipes
//! (facts-and-offers.md, decisions 3, 5, 8, 11).

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::{condition_digest, is_condition_type};

/// Default organisation scope when omitted (decision 11).
pub const DEFAULT_SCOPE: &str = "default";

pub(crate) fn default_scope() -> String {
    DEFAULT_SCOPE.to_owned()
}

/// Errors produced when validating conditions, offers, or recipes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConditionError {
    #[error("unknown condition type {0:?}; offers may name only registered condition types")]
    UnknownType(String),
    #[error("condition digest failed: {0}")]
    Digest(String),
    #[error("invalid offer {offer:?}: {detail}")]
    InvalidOffer { offer: String, detail: String },
    #[error("invalid recipe {recipe:?}: {detail}")]
    InvalidRecipe { recipe: String, detail: String },
}

/// Checked truth value of a condition row. Unknown is never treated as false.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Holds {
    True,
    False,
    Unknown,
}

/// A typed condition predicate over subjects, identified by its canonical digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    #[serde(rename = "type")]
    pub condition_type: String,
    #[serde(default)]
    pub arguments: BTreeMap<String, Value>,
    #[serde(default)]
    pub digest: String,
    #[serde(default = "default_scope")]
    pub scope: String,
}

impl Condition {
    /// Builds a validated condition with its canonical RFC 8785 digest.
    pub fn new(
        condition_type: impl Into<String>,
        arguments: BTreeMap<String, Value>,
        scope: impl Into<String>,
    ) -> Result<Self, ConditionError> {
        let condition_type = condition_type.into();
        let scope = scope.into();
        let scope = if scope.is_empty() {
            default_scope()
        } else {
            scope
        };
        let digest = condition_digest(&condition_type, &arguments, &scope)?;
        Ok(Self {
            condition_type,
            arguments,
            digest,
            scope,
        })
    }

    /// Returns this condition's canonical digest, computing it if not populated.
    pub fn canonical_digest(&self) -> Result<String, ConditionError> {
        condition_digest(&self.condition_type, &self.arguments, &self.scope)
    }
}

/// Who observed a checked condition row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionObserver {
    pub daemon: String,
    pub operation: String,
    pub kind: String,
    pub instance: String,
}

/// Reference to evidence backing a checked condition row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionEvidence {
    pub kind: String,
    pub selector: String,
    pub summary: String,
}

/// Access context under which a condition was checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionAccess {
    pub principal: String,
    pub destination: String,
}

/// One row of the `conditions` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionRow {
    #[serde(default = "default_scope")]
    pub scope: String,
    pub condition: Condition,
    pub holds: Holds,
    pub observer: ConditionObserver,
    pub observed_generation: u64,
    pub at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_at: Option<Timestamp>,
    #[serde(default)]
    pub evidence: Vec<ConditionEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<ConditionAccess>,
}

impl ConditionRow {
    /// Reports whether this checked row is current at `now` and matches `current_generation`
    /// when a subject generation is supplied.
    pub fn is_current(&self, now: Timestamp, current_generation: Option<u64>) -> bool {
        if let Some(stale) = self.stale_at
            && now >= stale
        {
            return false;
        }
        if let Some(gen_now) = current_generation
            && self.observed_generation != gen_now
        {
            return false;
        }
        true
    }
}

/// A template or concrete condition clause in an offer's `requires` or `establishes` list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionClause {
    #[serde(rename = "type")]
    pub condition_type: String,
    #[serde(default)]
    pub arguments: BTreeMap<String, String>,
}

/// Honest transport and DNS capability bounds declared by an offer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carries {
    #[serde(default)]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
}

impl Carries {
    /// Reports whether this offer's `carries` covers a requested protocol and DNS scope.
    pub fn covers(&self, protocol: Option<&str>, dns: Option<&str>) -> bool {
        if let Some(proto) = protocol
            && !self.protocols.is_empty()
            && !self.protocols.iter().any(|p| p == proto)
        {
            return false;
        }
        if let Some(d) = dns
            && !self.dns.is_empty()
            && d != "any"
            && !self.dns.iter().any(|item| item == d || item == "any")
        {
            return false;
        }
        true
    }
}

/// Role bundle offer declared in a bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub offer: String,
    #[serde(default)]
    pub instance: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default)]
    pub uses: Vec<String>,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub requires: Vec<ConditionClause>,
    #[serde(default)]
    pub establishes: Vec<ConditionClause>,
    #[serde(default)]
    pub carries: Carries,
    #[serde(default)]
    pub owns: Vec<String>,
    /// Shared or external resources this offer would mutate without owning (decision 8).
    #[serde(default)]
    pub touches_unowned: Vec<String>,
    #[serde(default)]
    pub effects: Vec<String>,
}

impl Offer {
    /// Validates that every condition clause names a registered condition type.
    pub fn validate(&self) -> Result<(), ConditionError> {
        if self.offer.trim().is_empty() {
            return Err(ConditionError::InvalidOffer {
                offer: self.offer.clone(),
                detail: "offer name must not be empty".into(),
            });
        }
        for clause in self.requires.iter().chain(self.establishes.iter()) {
            if !is_condition_type(&clause.condition_type) {
                return Err(ConditionError::UnknownType(clause.condition_type.clone()));
            }
        }
        Ok(())
    }
}

/// Command executed inside a guest by a recipe step or readiness check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeCommand {
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
}

/// Compute constraints requested by a recipe.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeNeed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
}

/// Service connectivity requested by a recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceNeed {
    pub service: String,
    pub protocols: Vec<String>,
    pub dns: String,
}

/// Resource, service, and destination requirements of a recipe.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeNeeds {
    #[serde(default)]
    pub compute: ComputeNeed,
    #[serde(default)]
    pub services: Vec<ServiceNeed>,
    #[serde(default)]
    pub destinations: Vec<String>,
}

/// One provisioning step in a declarative recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeStep {
    pub name: String,
    pub class: String,
    pub run: RecipeCommand,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup: Option<RecipeCommand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
}

/// One readiness check in a declarative recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeReadyCheck {
    pub name: String,
    pub run: RecipeCommand,
}

/// Declarative machine recipe document (facts-and-offers.md, "The recipe").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub recipe: String,
    pub version: u32,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default)]
    pub capture: bool,
    #[serde(default)]
    pub inputs: BTreeMap<String, Value>,
    pub needs: RecipeNeeds,
    pub steps: Vec<RecipeStep>,
    #[serde(default)]
    pub ready: Vec<RecipeReadyCheck>,
    #[serde(default)]
    pub provides: Vec<String>,
}

impl Recipe {
    /// Validates the recipe's step class rules (a `reconcilable_write` step must carry `lookup`).
    pub fn validate(&self) -> Result<(), ConditionError> {
        if self.recipe.trim().is_empty() || self.version != 1 {
            return Err(ConditionError::InvalidRecipe {
                recipe: self.recipe.clone(),
                detail: "recipe requires a non-empty name and version == 1".into(),
            });
        }
        for step in &self.steps {
            if step.class == "reconcilable_write" && step.lookup.is_none() {
                return Err(ConditionError::InvalidRecipe {
                    recipe: self.recipe.clone(),
                    detail: format!(
                        "reconcilable_write step {:?} must declare lookup",
                        step.name
                    ),
                });
            }
            if step.run.argv.is_empty() {
                return Err(ConditionError::InvalidRecipe {
                    recipe: self.recipe.clone(),
                    detail: format!("step {:?} run.argv must not be empty", step.name),
                });
            }
        }
        Ok(())
    }
}
