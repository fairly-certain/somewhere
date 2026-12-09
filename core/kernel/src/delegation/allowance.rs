use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_store::{Full, Txn};

use crate::intent::{Intent, Scope};
use crate::kernel::{Abort, Core};
use crate::principal::{ComputeAllowance, Principal};

use super::{Acting, charge, check};

/// The grant's input, as Go's `kernel.KernelSchema` writes it, so a client that negotiated
/// with the Go daemon names the same digest. What each member means is the descriptor's
/// (crate::describe), which the MCP export writes into the tool's input schema.
pub const GRANT_INPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"sw:kernel.delegation.grant.v1/in","capability":"kernel.delegation.grant.v1","type":"object","properties":{"run":{"type":"string","pattern":"^agent:[^/]+/.+$"},"ceiling":{"type":"string","minLength":1},"expires":{"type":"string","format":"date-time"},"compute_allowance":{"type":"object","additionalProperties":false,"properties":{"allow_billing_models":{"type":"array","items":{"type":"string","enum":["local_free","included_pool","payg"]}},"payg_max_usd_per_run":{"type":"number","minimum":0},"max_concurrent_sandboxes":{"type":"integer","minimum":0},"default_lease_minutes":{"type":"integer","minimum":1},"require_residency":{"type":"string","enum":["local","eu","us","ch","uk","ap"]}}}},"required":["run","ceiling","expires"]}"#;

/// The grant's result: the delegation it held and the run it held it for.
pub(crate) const GRANT_OUTPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"sw:kernel.delegation.grant.v1/out","capability":"kernel.delegation.grant.v1","type":"object","properties":{"run":{"type":"string"},"delegation":{"type":"object","required":["for","ceiling","expires","granted_by"],"properties":{"for":{"type":"string"},"ceiling":{"type":"string"},"expires":{"type":"string","format":"date-time"},"granted_by":{"type":"string"},"compute_allowance":{"type":"object"}}}},"required":["run","delegation"]}"#;

/// A grant's arguments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantArguments {
    pub run: Principal,
    pub ceiling: String,
    pub expires: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_allowance: Option<ComputeAllowance>,
}

impl GrantArguments {
    /// A grant's arguments, refused unless the run is an agent run and a ceiling is named.
    pub fn parse(arguments: &Value) -> Result<GrantArguments, String> {
        let grant: GrantArguments = serde_json::from_value(arguments.clone()).map_err(|e| {
            format!(
                "a grant is {{\"run\": \"agent:<harness>/<run>\", \"ceiling\": name, \"expires\": RFC 3339}}: {e}"
            )
        })?;
        if !matches!(grant.run, Principal::Agent { .. }) {
            return Err(format!(
                "a grant's run is agent:<harness>/<run>, not {}",
                grant.run
            ));
        }
        if grant.ceiling.trim().is_empty() {
            return Err("a grant names its ceiling".into());
        }
        if let Some(ca) = &grant.compute_allowance {
            ca.validate()?;
        }
        Ok(grant)
    }
}

/// Checks a non-proxied delegated run's Intent, charges its bucket if fresh, and backfills
/// the active grant's `compute_allowance` when omitted by the caller.
pub(crate) fn admit_intent_delegation(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    intent: &mut Intent,
    now: Timestamp,
) -> Result<(), Abort> {
    if intent.delegation.as_ref().is_none_or(|d| d.proxy.is_some())
        || core
            .decl_of_in(&intent.context, &intent.capability, &intent.principal)
            .is_none()
    {
        return Ok(());
    }
    let fresh = !core.has_key_in_tx(tx, &Scope::of(intent), &intent.key)?;
    let acting = if fresh {
        Acting::Sending
    } else {
        Acting::Reading
    };
    let grant = match intent.delegation.as_ref() {
        Some(delegation) => check(core, &intent.principal, delegation, acting, now)?,
        None => return Ok(()),
    };
    if fresh {
        charge(core, tx, &intent.principal, now)?;
    }
    if let Some(d) = &mut intent.delegation
        && d.compute_allowance.is_none()
    {
        d.compute_allowance = grant.delegation.compute_allowance;
    }
    Ok(())
}
