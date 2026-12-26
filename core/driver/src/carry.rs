//! The proxy's entry points (commit 19): the owner a root Intent goes to, carrying it there
//! through the catalogue, an Operation another daemon owns that this one carried, and the
//! kernel's proxy records and ceiling checks, each on the driver's thread.

use serde_json::Value;
use sw_compute::InstanceId;
use sw_kernel::{Budget, Code, DaemonId, Intent, OperationId, Refusal, ViewRequest};

use crate::Daemon;
use crate::daemon::qualified;
use crate::error::{CoreError, reason};
use crate::target::{Target, resolve};

impl Daemon {
    /// The daemon that owns what a root `intent` acts on, when that is another daemon this
    /// one replicates: the owner of the machine its capability acts on, the resource its
    /// arguments name at `/machine`, by the catalogue's `machines` row. None for an Intent
    /// with a parent, one whose capability acts on no machine, one whose machine is this
    /// daemon's or unknown here, and for a daemon with no catalogue: it is submitted here,
    /// where an unknown machine is refused as before.
    pub async fn owner_of(&self, intent: &Intent) -> Option<String> {
        if intent.parent.is_some() {
            return None;
        }
        self.owner_of_call(&intent.capability, &intent.arguments)
            .await
    }

    /// The daemon that owns what a root call of `capability` with `arguments` acts on, as
    /// [`Daemon::owner_of`] reads it: a read served outside any Operation is declined for a
    /// machine another daemon owns, so it is carried there as its Intent would be.
    pub async fn owner_of_call(
        &self,
        capability: &sw_kernel::CapabilityName,
        arguments: &Value,
    ) -> Option<String> {
        let catalogue = self.shared.catalogue.as_ref()?;
        if !catalogue.has_remote_rows("machines") {
            return None;
        }
        // Only a capability that acts on the machine its arguments name, by its declared
        // resource, goes to that machine's owner: a composite that names a machine for its
        // children runs here, and carries a child there itself. A claim capability targeting
        // `/subject` relays to the owner of the subject's leading resource ID (edges.md, decision 10).
        let decl = self.shared.registry.get(capability)?;
        let machine = match decl.resource.as_ref().and_then(|r| r.pointer()) {
            Some("/machine") => arguments.get("machine")?.as_str()?.to_owned(),
            Some("/subject") => {
                let subject = arguments.get("subject")?.as_str()?;
                subject.split('/').next()?.to_owned()
            }
            _ => return None,
        };
        let page = self
            .catalogue_view(ViewRequest {
                view: "machines".into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await
            .ok()?;
        let name = qualified(&page, &machine);
        let host = InstanceId::new("local").ok()?;
        match resolve(&page, &name, None, &host, self.shared.info.id).ok()? {
            Target::Remote { owner, .. } => Some(owner),
            Target::Local { .. } => None,
        }
    }

    /// Carries `intent` to `owner` under a proxy (crate::Catalogue::carry).
    pub async fn carry(&self, owner: &str, intent: Intent) -> Result<crate::Carried, CoreError> {
        let catalogue = self.shared.catalogue.clone().ok_or_else(|| {
            CoreError::from(Refusal::new(
                Code::AuthorityUnavailable,
                reason::SW_TARGET_REMOTE,
                format!("{owner} owns it, and this daemon carries nothing to another daemon"),
            ))
        })?;
        catalogue
            .carry(self, owner, intent)
            .await
            .map_err(|r| self.refused(r))
    }

    /// Subscribes to updates to replicated Operation journals, when supported.
    pub fn remote_changes(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        self.shared.catalogue.as_ref()?.remote_changes()
    }

    /// The Operation `id` when another daemon owns it and this one carried it there.
    pub async fn remote(&self, id: OperationId) -> Option<crate::Remote> {
        self.shared.catalogue.clone()?.remote(self, id).await
    }

    /// The Operation `owner` admitted for `intent`'s key, found without carrying anything
    /// (crate::Catalogue::carried_at_owner): none when the owner names none, or when this
    /// daemon carries nothing to another daemon.
    pub async fn carried_at_owner(
        &self,
        owner: &str,
        intent: &Intent,
    ) -> Result<Option<Value>, CoreError> {
        let Some(catalogue) = self.shared.catalogue.clone() else {
            return Ok(None);
        };
        catalogue
            .carried_at_owner(self, owner, intent)
            .await
            .map_err(|r| self.refused(r))
    }

    /// The ceiling check of `intent` under its delegation here
    /// (sw_kernel::Kernel::ceiling_of).
    pub async fn ceiling_of(
        &self,
        intent: Intent,
    ) -> Result<Option<sw_kernel::policy::CeilingCheck>, CoreError> {
        self.read_call(move |kernel, now| kernel.ceiling_of(&intent, now))
            .await
    }

    /// The Decision the policy would give this call, never recorded, and the capability's
    /// effect class (sw_kernel::Kernel::preview): what a transport reads before it serves
    /// a read outside any Operation.
    pub async fn preview(
        &self,
        principal: sw_kernel::Principal,
        delegation: Option<sw_kernel::Delegation>,
        capability: sw_kernel::CapabilityName,
        arguments: Value,
    ) -> Result<(sw_kernel::policy::Effect, sw_kernel::EffectClass), CoreError> {
        self.preview_in(
            principal,
            delegation,
            capability,
            arguments,
            Default::default(),
        )
        .await
    }

    /// Evaluates a non-journaled read in the same Context as its target lookup.
    pub async fn preview_in(
        &self,
        principal: sw_kernel::Principal,
        delegation: Option<sw_kernel::Delegation>,
        capability: sw_kernel::CapabilityName,
        arguments: Value,
        context: sw_kernel::ContextId,
    ) -> Result<(sw_kernel::policy::Effect, sw_kernel::EffectClass), CoreError> {
        self.read_call(move |kernel, now| {
            kernel.preview_in(
                &principal,
                delegation.as_ref(),
                &capability,
                &arguments,
                context,
                now,
            )
        })
        .await?
        .map_err(|e| self.refused(e))
    }

    /// Records on the proxy record `record` what it ran (sw_kernel::proxy).
    pub async fn record_proxied(
        &self,
        record: OperationId,
        ran: sw_kernel::proxy::ProxiedRef,
    ) -> Result<(), CoreError> {
        self.call(move |kernel, now| kernel.record_proxied(record, ran, now))
            .await?
            .map_err(|e| self.refused(crate::error::from_kernel(e)))
    }

    /// What this daemon carried to another daemon for the Operation `id` there: the proxy
    /// record, what it ran and the record's arguments.
    pub async fn carried(
        &self,
        id: OperationId,
    ) -> Result<Option<(OperationId, sw_kernel::proxy::ProxiedRef, Value)>, CoreError> {
        self.call(move |kernel, _| kernel.carried(id)).await
    }

    /// The live Operations another daemon carried here under a proxy, with the daemon that
    /// carried each: whom to tell when their journals grow.
    pub async fn carried_here(&self) -> Result<Vec<(OperationId, DaemonId)>, CoreError> {
        self.call(|kernel, _| {
            kernel
                .operations()
                .filter(|op| !op.settled())
                .filter_map(|op| {
                    let via = op.delegation.as_ref()?.proxy.as_ref()?.via;
                    Some((op.id, via))
                })
                .collect()
        })
        .await
    }

    /// The live (unsettled) Operations and their capability names, used to rebuild follower
    /// tracking state after [`crate::Follow::Behind`].
    pub async fn live_operation_capabilities(
        &self,
    ) -> Result<Vec<(OperationId, sw_kernel::CapabilityName)>, CoreError> {
        self.call(|kernel, _| {
            kernel
                .operations()
                .filter(|op| !op.settled())
                .map(|op| (op.id, op.capability.clone()))
                .collect()
        })
        .await
    }
}
