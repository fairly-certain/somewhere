//! Builds kernel [`CapabilityDecl`] values from checked bundle manifests: wires `leases`,
//! `compensates`, `callers`, `CliHint`, `NonReplayable`, `ReconcilableWrite`, and `publishes`.

use std::sync::{Arc, Weak};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_contract::{
    BundleCapability, BundleCapabilityCallersItem, BundleCapabilityCancellationItem,
    BundleCapabilityWhenBusy, BundleLease, BundleLeaseKind, BundleLeaseMode, EffectClass,
};
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::describe::NEVER_DIRECTLY;
use sw_kernel::{
    CapabilityDecl, CapabilityName, Compensation, Disposition, Effect, LeaseDecl, LeaseOn, Mode,
    Observation, OperationId, Receipt, ResourceKind, Reverse, Undone, WhenBusy,
};

use crate::ExtensionError;
use crate::manifest::Manifest;
use crate::manifest_ext::LeaseExt;
use crate::modules::{Behind, Modules, Offer};
use crate::modules_invoke::Invoke;

/// A member of an output schema whose own schema is the spill shape, `head` and
/// `omitted_bytes`: the result carries it as bulk text.
fn spilled_members(schema: &Value) -> Vec<String> {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };
    props
        .iter()
        .filter(|(_, p)| {
            p.pointer("/properties/head").is_some()
                && p.pointer("/properties/omitted_bytes").is_some()
        })
        .map(|(name, _)| name.clone())
        .collect()
}

fn build_lease(
    manifest: &Manifest,
    p: &BundleCapability,
    lease: &BundleLease,
    ext: Option<&LeaseExt>,
    properties: &Map<String, Value>,
) -> LeaseDecl {
    let kind = match lease.kind {
        BundleLeaseKind::Workspace => ResourceKind::Workspace,
        BundleLeaseKind::Device => ResourceKind::Device,
        BundleLeaseKind::Workflow => ResourceKind::Workflow,
        BundleLeaseKind::Resource => ResourceKind::Resource,
    };
    let mode = match lease.mode {
        BundleLeaseMode::ExclusiveWrite => Mode::ExclusiveWrite,
        BundleLeaseMode::CompatibleRead => Mode::CompatibleRead,
        BundleLeaseMode::Owner => Mode::Owner,
    };
    let on = if let Some(ptr) = ext.and_then(|e| e.pointer.as_deref()) {
        LeaseOn::Member(ptr.to_owned())
    } else if let Some(fixed) = ext.and_then(|e| e.fixed.as_deref()) {
        LeaseOn::Fixed(fixed.to_owned())
    } else if let Some(names) = lease.names.as_deref().filter(|s| !s.is_empty()) {
        if names.starts_with('/') {
            LeaseOn::Member(names.to_owned())
        } else if properties.contains_key(names) {
            LeaseOn::Member(format!("/{names}"))
        } else {
            LeaseOn::Fixed(names.to_owned())
        }
    } else {
        LeaseOn::Fixed(format!("{}:{}", manifest.id(), p.capability.as_str()))
    };
    let ttl_secs = ext
        .and_then(|e| e.ttl_seconds)
        .filter(|s| *s > 0)
        .unwrap_or_else(|| p.timeout_seconds.max(60));
    let ttl = SignedDuration::from_secs(i64::try_from(ttl_secs).unwrap_or(600));
    let mut decl = LeaseDecl::on(kind, mode, on, ttl);
    let label = lease
        .names
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| ext.and_then(|e| e.pointer.as_deref()))
        .or_else(|| ext.and_then(|e| e.fixed.as_deref()));
    if let Some(label) = label {
        decl = decl.naming(label);
    }
    if lease.waits == Some(true) {
        decl = decl.waiting();
    }
    if ext.and_then(|e| e.owned) == Some(true) {
        decl = decl.owned();
    }
    let context_scoped = ext.and_then(|e| e.context_scoped).unwrap_or(matches!(
        kind,
        ResourceKind::Workspace | ResourceKind::Workflow | ResourceKind::Resource
    ));
    if context_scoped {
        decl = decl.context_scoped();
    }
    decl
}

fn build_compensation(p: &BundleCapability) -> Result<Option<Compensation>, ExtensionError> {
    let Some(comp) = &p.compensates else {
        return Ok(None);
    };
    let capability = CapabilityName::new(comp.as_str()).map_err(|e| ExtensionError::Manifest {
        reason: "SW_MANIFEST_CAPABILITY_ID",
        message: e.to_string(),
    })?;
    Ok(Some(Compensation {
        capability,
        reverse: Arc::new(|undone: &Undone<'_>| {
            if let Some(args) = undone.output.get("compensation_arguments")
                && args.is_object()
            {
                return Ok(Reverse::With(args.clone()));
            }
            if undone.arguments.is_object() {
                return Ok(Reverse::With(undone.arguments.clone()));
            }
            Ok(Reverse::With(Value::Object(undone.output.clone())))
        }),
    }))
}

fn effective_use_when(p: &BundleCapability) -> Option<String> {
    let model_callable = p.callers.contains(&BundleCapabilityCallersItem::Model);
    if model_callable {
        return p.selection.use_when.clone();
    }
    match &p.selection.use_when {
        Some(text) if text.starts_with(NEVER_DIRECTLY) => Some(text.clone()),
        Some(text) => Some(format!("{NEVER_DIRECTLY}: {text}")),
        None => Some(format!(
            "{NEVER_DIRECTLY}: restricted to tool callers (callers omits model)."
        )),
    }
}

/// Each capability the Generation provides, declared with the handler that reaches its code.
pub(crate) fn declarations(
    modules: &Weak<Modules>,
    digest: Digest<BundleKind>,
    offer: &Offer,
) -> Result<Vec<CapabilityDecl>, ExtensionError> {
    let manifest = &offer.manifest;
    let mut decls = Vec::new();
    for p in &manifest.manifest.provides {
        let name =
            CapabilityName::new(p.capability.as_str()).map_err(|e| ExtensionError::Manifest {
                reason: "SW_MANIFEST_CAPABILITY_ID",
                message: e.to_string(),
            })?;
        let input = manifest.schema(&p.schema_in)?.clone();
        let output = manifest.schema(&p.schema_out)?.clone();
        let during_effect = p
            .cancellation
            .contains(&BundleCapabilityCancellationItem::DuringEffect);
        let kernel_effect = match p.effect {
            EffectClass::RepeatableRead => sw_kernel::EffectClass::RepeatableRead,
            EffectClass::IdempotentWrite => sw_kernel::EffectClass::IdempotentWrite,
            EffectClass::NonReplayable => sw_kernel::EffectClass::NonReplayable,
            EffectClass::ReconcilableWrite => sw_kernel::EffectClass::ReconcilableWrite,
        };
        let invoke = Arc::new(Invoke {
            modules: modules.clone(),
            digest,
            bundle: manifest.id().to_owned(),
            capability: name.clone(),
            timeout: Duration::from_secs(p.timeout_seconds.max(1)),
            during_effect,
            read: p.effect == EffectClass::RepeatableRead,
            effect: kernel_effect,
            spilled: spilled_members(output.value()),
        });
        let effect = match p.effect {
            EffectClass::RepeatableRead => Effect::RepeatableRead(invoke),
            EffectClass::IdempotentWrite => Effect::IdempotentWrite(invoke),
            EffectClass::NonReplayable => Effect::NonReplayable(invoke),
            EffectClass::ReconcilableWrite => Effect::ReconcilableWrite(invoke),
        };
        let properties = input
            .value()
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut decl =
            CapabilityDecl::new(name.clone(), input, output.clone(), effect, manifest.id());
        decl.interruptible = during_effect && p.effect != EffectClass::ReconcilableWrite;
        decl.when_busy = match p.when_busy {
            BundleCapabilityWhenBusy::Steer => WhenBusy::Steer,
            BundleCapabilityWhenBusy::Queue => WhenBusy::Queue,
            BundleCapabilityWhenBusy::Reject => WhenBusy::Reject,
        };
        decl.steerable = p.steerable.clone();
        if let Some(limit) = p
            .restart_limit
            .and_then(|l| u8::try_from(l.get()).ok())
            .and_then(std::num::NonZeroU8::new)
        {
            decl.restart_limit = sw_kernel::RestartLimit::lowered(limit);
        }
        let lease_exts = manifest.extensions.lease_exts.get(p.capability.as_str());
        decl.leases = p
            .leases
            .iter()
            .enumerate()
            .map(|(i, lease)| {
                let ext = lease_exts.and_then(|list| list.get(i));
                build_lease(manifest, p, lease, ext, &properties)
            })
            .collect();
        decl.compensation = build_compensation(p)?;
        if let Some(extra) = manifest.extensions.publishes.get(p.capability.as_str()) {
            for view in extra {
                if !decl.publishes.contains(view) {
                    decl.publishes.push(view.clone());
                }
            }
        }
        for view in manifest.views() {
            let feeds =
                view.capability == name || view.updates.iter().any(|u| u.capability == name);
            if feeds && !decl.publishes.contains(&view.fold.view) {
                decl.publishes.push(view.fold.view.clone());
            }
        }
        decl.timeout =
            SignedDuration::from_secs(i64::try_from(p.timeout_seconds.max(1)).unwrap_or(600) + 30);
        decl.bulk = spilled_members(output.value());
        decl.evidence = output.value().pointer("/properties/derived_from").is_some();
        if let Behind::Installed(installed) = &offer.code
            && installed.trust == crate::installed::Trust::Untrusted
        {
            decl.origin = Some(sw_kernel::describe::Origin {
                bundle: manifest.id().to_owned(),
                signer: installed.signer.clone().unwrap_or_default(),
            });
        }
        decl.describe = sw_kernel::describe::Describe {
            summary: p.summary.clone(),
            use_when: effective_use_when(p),
            avoid_when: p.selection.avoid_when.clone(),
            prerequisites: p
                .prerequisites
                .iter()
                .map(|q| sw_kernel::describe::Prerequisite {
                    name: q.name.clone(),
                    detail: q.detail.clone(),
                })
                .collect(),
            example: p
                .examples
                .first()
                .map(|e| Value::Object(e.arguments.clone())),
            arguments: properties
                .iter()
                .map(|(n, s)| {
                    let t = s["description"].as_str().or(s["title"].as_str());
                    (n.clone(), t.unwrap_or(n).into())
                })
                .collect(),
            cli: manifest
                .extensions
                .cli_hints
                .get(p.capability.as_str())
                .cloned(),
        };
        decls.push(decl);
    }
    Ok(decls)
}

const INLINE: usize = sw_kernel::BULK_INLINE;

pub(crate) fn apply_spill(output: &mut Map<String, Value>, result: &Value, spilled: &[String]) {
    if let Some(spill) = result["spill"].as_object() {
        for (member, text) in spill {
            let Some(text) = text.as_str() else { continue };
            let value = if text.len() <= INLINE || !spilled.iter().any(|m| m == member) {
                json!({"head": text, "omitted_bytes": 0})
            } else {
                json!(text)
            };
            output.insert(member.clone(), value);
        }
    }
}

pub(crate) fn parse_reconcile_disposition(
    bundle: &str,
    reference: &str,
    operation: OperationId,
    spilled: &[String],
    val: Value,
) -> Disposition {
    let native = val.get("native").cloned().unwrap_or_else(|| val.clone());
    let observation = Observation {
        provider: bundle.to_owned(),
        native: native.clone(),
    };
    match val.get("disposition").and_then(Value::as_str) {
        Some("completed") => {
            let mut output = val["data"].as_object().cloned().unwrap_or_default();
            apply_spill(&mut output, &val, spilled);
            let outcome = Receipt {
                provider: bundle.to_owned(),
                native: json!({"operation": operation.to_string(), "bundle": reference, "reconciled": native}),
                output,
                summary: val["summary"].as_str().unwrap_or_default().to_owned(),
                resource_generation: val["resource_generation"].as_u64(),
            };
            Disposition::Completed {
                outcome,
                observation,
            }
        }
        Some("pending") => {
            let secs = val["retry_seconds"].as_u64().unwrap_or(5).max(1);
            Disposition::Pending {
                observation,
                retry: SignedDuration::from_secs(i64::try_from(secs).unwrap_or(5)),
            }
        }
        Some("absent") => {
            let proof = val
                .get("proof")
                .or_else(|| val.get("revision"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            match val.get("basis").and_then(Value::as_str) {
                Some("converging_state") => Disposition::absent_from_state(observation, proof),
                _ => Disposition::absent(observation, proof),
            }
        }
        _ => Disposition::Unknown { observation },
    }
}

impl Modules {
    /// Declarative `FoldSpec` Views declared across offered bundles with their owning bundle ID,
    /// preferring each bundle's active (`.current`) Generation first (deduped by View name).
    pub fn bundle_view_decls(&self) -> Vec<(String, sw_kernel::ViewDecl)> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        let offered = self.offered_read();
        let active_map: std::collections::BTreeMap<String, Digest<BundleKind>> = self
            .active_generations
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for digest in active_map.values() {
            if let Some(offer) = offered.get(digest) {
                let bundle = offer.manifest.id().to_owned();
                for decl in offer.manifest.view_decls() {
                    if seen.insert(decl.fold.view.clone()) {
                        out.push((bundle.clone(), decl));
                    }
                }
            }
        }
        for offer in offered.values() {
            let bundle = offer.manifest.id().to_owned();
            if active_map.contains_key(&bundle) {
                continue;
            }
            for decl in offer.manifest.view_decls() {
                if seen.insert(decl.fold.view.clone()) {
                    out.push((bundle.clone(), decl));
                }
            }
        }
        out
    }

    /// Declarative `FoldSpec` Views declared across offered bundles, preferring each bundle's
    /// active (`.current`) Generation first (deduped by View name).
    pub fn view_decls(&self) -> Vec<sw_kernel::ViewDecl> {
        self.bundle_view_decls()
            .into_iter()
            .map(|(_, d)| d)
            .collect()
    }

    /// Declarative kernel [`sw_kernel::NotificationRule`] entries declared across offered
    /// bundles with their owning bundle ID, preferring each bundle's active (`.current`)
    /// Generation first.
    pub fn bundle_notification_rules(&self) -> Vec<(String, sw_kernel::NotificationRule)> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        let offered = self.offered_read();
        let active_map: std::collections::BTreeMap<String, Digest<BundleKind>> = self
            .active_generations
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for digest in active_map.values() {
            if let Some(offer) = offered.get(digest) {
                let bundle = offer.manifest.id().to_owned();
                for rule in offer.manifest.notification_rules() {
                    if seen.insert(rule.id.clone()) {
                        out.push((bundle.clone(), rule.clone()));
                    }
                }
            }
        }
        for offer in offered.values() {
            let bundle = offer.manifest.id().to_owned();
            if active_map.contains_key(&bundle) {
                continue;
            }
            for rule in offer.manifest.notification_rules() {
                if seen.insert(rule.id.clone()) {
                    out.push((bundle.clone(), rule.clone()));
                }
            }
        }
        out
    }

    /// Declarative kernel [`sw_kernel::NotificationRule`] entries declared across offered
    /// bundles, preferring each bundle's active (`.current`) Generation first.
    pub fn notification_rules(&self) -> Vec<sw_kernel::NotificationRule> {
        self.bundle_notification_rules()
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    }
}
