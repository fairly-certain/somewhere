//! Recipe digesting, requirement expansion, and planner offer synthesis
//! (docs/proposals/forge/core-platform/facts-and-offers.md, F4).
//!
//! Zero kind or product names appear here (Rule 14).

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde_json::json;

use crate::catalog::{ACCESS_V1, EXEC_V1, REACH_V1, READY_V1, RECIPE_V1};
use crate::model::{
    Carries, Condition, ConditionClause, ConditionError, DEFAULT_SCOPE, Offer, Recipe,
};

impl Recipe {
    /// Deterministic SHA-256 digest pinning this recipe document's Generation.
    pub fn digest(&self) -> Result<String, ConditionError> {
        let raw = serde_json::to_string(self).map_err(|e| ConditionError::InvalidRecipe {
            recipe: self.recipe.clone(),
            detail: format!("serialise recipe: {e}"),
        })?;
        let d = sw_digest::digest::<sw_digest::Payload>(&raw).map_err(|e| {
            ConditionError::InvalidRecipe {
                recipe: self.recipe.clone(),
                detail: format!("canonicalise recipe: {e}"),
            }
        })?;
        Ok(d.to_string())
    }

    /// Expands this recipe's `needs` into concrete [`Condition`] requirements for `machine`.
    pub fn required_conditions(&self, machine: &str) -> Result<Vec<Condition>, ConditionError> {
        self.validate()?;
        let scope = if self.scope.is_empty() {
            DEFAULT_SCOPE
        } else {
            self.scope.as_str()
        };
        let mut out = vec![Condition::new(
            EXEC_V1,
            BTreeMap::from([("machine".into(), json!(machine))]),
            scope,
        )?];
        for svc in &self.needs.services {
            for proto in &svc.protocols {
                out.push(Condition::new(
                    REACH_V1,
                    BTreeMap::from([
                        ("from".into(), json!(machine)),
                        ("service".into(), json!(svc.service)),
                        ("protocol".into(), json!(proto)),
                        ("dns".into(), json!(svc.dns)),
                    ]),
                    scope,
                )?);
            }
        }
        for dest in &self.needs.destinations {
            out.push(Condition::new(
                ACCESS_V1,
                BTreeMap::from([
                    ("principal".into(), json!(format!("machine:{machine}"))),
                    ("destination".into(), json!(dest)),
                ]),
                scope,
            )?);
        }
        Ok(out)
    }

    /// Synthesizes the planner [`Offer`] declared by this recipe document:
    /// requires `exec.v1`, every needed service `reach.v1`, and every needed destination
    /// `access.v1`; establishes `recipe.v1` and each `ready.v1` check.
    pub fn to_offer(&self, instance: &str) -> Result<Offer, ConditionError> {
        self.validate()?;
        let digest = self.digest()?;
        let scope = if self.scope.is_empty() {
            DEFAULT_SCOPE.to_owned()
        } else {
            self.scope.clone()
        };
        let mut requires = vec![ConditionClause {
            condition_type: EXEC_V1.into(),
            arguments: BTreeMap::from([("machine".into(), "$machine".into())]),
        }];
        for svc in &self.needs.services {
            for proto in &svc.protocols {
                requires.push(ConditionClause {
                    condition_type: REACH_V1.into(),
                    arguments: BTreeMap::from([
                        ("from".into(), "$machine".into()),
                        ("service".into(), svc.service.clone()),
                        ("protocol".into(), proto.clone()),
                        ("dns".into(), svc.dns.clone()),
                    ]),
                });
            }
        }
        for dest in &self.needs.destinations {
            requires.push(ConditionClause {
                condition_type: ACCESS_V1.into(),
                arguments: BTreeMap::from([
                    ("principal".into(), "machine:$machine".into()),
                    ("destination".into(), dest.clone()),
                ]),
            });
        }
        let mut establishes = vec![ConditionClause {
            condition_type: RECIPE_V1.into(),
            arguments: BTreeMap::from([
                ("machine".into(), "$machine".into()),
                ("recipe".into(), self.recipe.clone()),
                ("recipe_generation".into(), digest),
            ]),
        }];
        for check in &self.ready {
            establishes.push(ConditionClause {
                condition_type: READY_V1.into(),
                arguments: BTreeMap::from([
                    ("machine".into(), "$machine".into()),
                    ("check".into(), check.name.clone()),
                ]),
            });
        }
        Ok(Offer {
            offer: format!("recipe.{}.v1", self.recipe),
            instance: instance.to_owned(),
            scope,
            uses: Vec::new(),
            inputs: BTreeMap::from([("machine".into(), "machine".into())]),
            requires,
            establishes,
            carries: Carries::default(),
            owns: vec![format!("recipe:{}", self.recipe)],
            touches_unowned: Vec::new(),
            effects: vec!["apply".into(), "verify".into()],
        })
    }
}

/// Parses a recipe step timeout string (`"30m"`, `"90s"`, `"1h"`) into a [`SignedDuration`],
/// falling back to `default_secs` when omitted or invalid.
pub fn parse_recipe_timeout(spec: Option<&str>, default_secs: i64) -> SignedDuration {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return SignedDuration::from_secs(default_secs);
    };
    let (digits, mult) = if let Some(v) = raw.strip_suffix('s') {
        (v, 1_i64)
    } else if let Some(v) = raw.strip_suffix('m') {
        (v, 60_i64)
    } else if let Some(v) = raw.strip_suffix('h') {
        (v, 3600_i64)
    } else {
        (raw, 1_i64)
    };
    digits
        .parse::<i64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|&secs| secs > 0)
        .map_or_else(
            || SignedDuration::from_secs(default_secs),
            SignedDuration::from_secs,
        )
}
