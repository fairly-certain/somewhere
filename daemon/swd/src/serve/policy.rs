//! Policy loading for `forged`: the shipped layer, the owner's `policy.yaml`, and saved
//! approvals beside the configuration.

use std::path::Path;

use sw_kernel::policy::{Layer, Policy, PolicyError};

use crate::{SwdError, approvals, stamp};

/// Loads the shipped default layer, optional `policy.yaml`, ceilings, and saved approvals
/// beside `config_path`.
pub(super) fn load(config_path: &Path) -> Result<Policy, SwdError> {
    let bad = |e: PolicyError| SwdError::Config {
        reason: "SW_POLICY_FILE",
        message: e.to_string(),
    };
    let dir = config_path.parent().unwrap_or(Path::new("."));
    let mut layers = vec![Layer::shipped(&stamp::build()).map_err(bad)?];
    let rules = dir.join("policy.yaml");
    if let Ok(text) = std::fs::read_to_string(&rules) {
        layers.push(Layer::parse(rules.display().to_string(), &text).map_err(bad)?);
    }
    let saved = approvals::load(&approvals::path(config_path)).map_err(bad)?;
    Ok(Policy {
        layers,
        ceilings: approvals::ceilings(dir).map_err(bad)?,
        saved,
        evaluator: sw_digest::digest(r#"{"evaluator":"swd"}"#)
            .map_err(|e| SwdError::Failed(e.to_string()))?,
    })
}
