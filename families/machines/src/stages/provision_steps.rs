//! Persistent guest provisioning step marker (`provision-steps.json`) used by
//! `Stage::Repositories` and its reconcile lookup.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sw_compute::{Executor, OperationContext, ProviderError, reason};

use crate::stages::guest_io;
use crate::stages::profile::GuestProfile;

const PROVISION_STEPS_PATH: &str = ".config/somewhere/provision-steps.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ProvisionSteps {
    pub(crate) branch: String,
    #[serde(default)]
    pub(crate) steps: BTreeMap<String, String>,
}

impl ProvisionSteps {
    pub(crate) fn done(&self, step: &str, branch: &str) -> bool {
        self.branch == branch && self.steps.get(step).is_some_and(|v| !v.is_empty())
    }

    pub(crate) fn clear(&mut self, branch: &str) {
        self.branch = branch.to_owned();
        self.steps.clear();
    }

    pub(crate) fn mark(&mut self, step: &str, at: String) {
        self.steps.insert(step.to_owned(), at);
    }
}

pub(crate) async fn read_provision_steps(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
    branch: &str,
) -> ProvisionSteps {
    let remote = format!("{}/{PROVISION_STEPS_PATH}", profile.guest_home());
    let Ok(Some(bytes)) = guest_io::read_file(executor, op, machine, &remote).await else {
        return ProvisionSteps {
            branch: branch.to_owned(),
            steps: BTreeMap::new(),
        };
    };
    match serde_json::from_slice::<ProvisionSteps>(&bytes) {
        Ok(record) if record.branch == branch => record,
        _ => ProvisionSteps {
            branch: branch.to_owned(),
            steps: BTreeMap::new(),
        },
    }
}

pub(crate) async fn write_provision_steps(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
    record: &ProvisionSteps,
) -> Result<(), ProviderError> {
    let mut bytes = serde_json::to_vec_pretty(record).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("encode provision steps: {e}"),
    })?;
    bytes.push(b'\n');
    let remote = format!("{}/{PROVISION_STEPS_PATH}", profile.guest_home());
    guest_io::push_file(executor, op, machine, &remote, 0o600, bytes, false).await
}
