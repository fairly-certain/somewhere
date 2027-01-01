//! The proxy's entry points (commit 19): the owner a root Intent goes to, carrying it there
//! through the catalogue, an Operation another daemon owns that this one carried, and the
//! kernel's proxy records and ceiling checks, each on the driver's thread.

use serde_json::Value;
use sw_compute::InstanceId;
use sw_kernel::{Code, DaemonId, Intent, OperationId, Refusal};

use crate::Daemon;
use crate::error::{CoreError, reason};
use crate::target::{Target, resolve_in};

/// Only a machine pointer is qualified by the caller's instance. A claim
/// subject already starts with a provider resource ID.
fn call_target<'a>(
    pointer: Option<&str>,
    arguments: &'a Value,
) -> Option<(&'a str, Option<&'a str>)> {
    match pointer? {
        "/machine" => Some((
            arguments.get("machine")?.as_str()?,
            arguments.get("instance").and_then(Value::as_str),
        )),
        "/subject" => Some((arguments.get("subject")?.as_str()?.split('/').next()?, None)),
        _ => None,
    }
}

impl Daemon {
    /// The daemon that owns what a root `intent` acts on, when that is another daemon this
    /// one replicates: the owner of the machine its capability acts on, the resource its
    /// arguments name at `/machine`, by the catalogue's `machines` row. None for an Intent
    /// with a parent, one whose capability acts on no machine, one whose machine is this
    /// daemon's or unknown here, and for a daemon with no catalogue: it is submitted here,
    /// where an unknown machine is refused as before. Ambiguous owners are
    /// refused here, before either local submission or forwarding.
    pub async fn owner_of(&self, intent: &Intent) -> Result<Option<String>, Refusal> {
        if intent.parent.is_some() {
            return Ok(None);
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
    ) -> Result<Option<String>, Refusal> {
        if !self
            .shared
            .catalogue
            .as_ref()
            .is_some_and(|c| c.has_remote_rows("machines"))
        {
            return Ok(None);
        }
        // Only a capability that acts on the machine its arguments name, by its declared
        // resource, goes to that machine's owner: a composite that names a machine for its
        // children runs here, and carries a child there itself. A claim capability targeting
        // `/subject` relays to the owner of the subject's leading resource ID (edges.md, decision 10).
        let pointer = self
            .registry()
            .get(capability)
            .and_then(|d| d.resource.as_ref()?.pointer());
        let Some((machine, requested)) = call_target(pointer, arguments) else {
            return Ok(None);
        };
        let parse = |id: &str| {
            InstanceId::new(id)
                .map_err(|e| Refusal::new(Code::Failed, reason::SW_TARGET_UNKNOWN, e.to_string()))
        };
        let instance = requested.map(parse).transpose()?;
        let host = parse("local")?;
        let page = self
            .catalogue_view(crate::target::machines_request())
            .await
            .map_err(|e| {
                Refusal::new(
                    Code::AuthorityUnavailable,
                    reason::SW_TARGET_REMOTE,
                    format!("could not resolve the owner of {machine}: {e}"),
                )
            })?;
        match resolve_in(
            &page,
            machine,
            instance.as_ref(),
            &host,
            self.shared.info.id,
            Some(self.registry()),
        )? {
            Some(Target::Remote { owner, .. }) => Ok(Some(owner)),
            // A new machine has no catalogue row and is admitted locally.
            Some(Target::Local { .. }) | None => Ok(None),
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

    /// Like [`Daemon::remote`], forwarding an optional `hydrate_max_bytes` ceiling so a remote
    /// owner can hydrate spilled output before answering.
    pub async fn remote_with_hydrate(
        &self,
        id: OperationId,
        hydrate_max_bytes: Option<usize>,
    ) -> Option<crate::Remote> {
        self.shared
            .catalogue
            .clone()?
            .remote_with_hydrate(self, id, hydrate_max_bytes)
            .await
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
        let context = Default::default();
        self.preview_in(principal, delegation, capability, arguments, context)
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
        self.preview_read(principal, delegation, capability, arguments, context)
            .await
            .map(|(effect, class, _)| (effect, class))
    }

    /// Return the very arguments policy authorised, even if inventory changes
    /// before the non-journaled handler begins.
    pub async fn preview_read(
        &self,
        principal: sw_kernel::Principal,
        delegation: Option<sw_kernel::Delegation>,
        capability: sw_kernel::CapabilityName,
        arguments: Value,
        context: sw_kernel::ContextId,
    ) -> Result<(sw_kernel::policy::Effect, sw_kernel::EffectClass, Value), CoreError> {
        self.read_call(move |kernel, now| {
            let mut bound = std::borrow::Cow::Owned(arguments);
            kernel
                .preview_bound_in(
                    &principal,
                    delegation.as_ref(),
                    &capability,
                    &mut bound,
                    context,
                    now,
                )
                .map(|(effect, class)| (effect, class, bound.into_owned()))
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
