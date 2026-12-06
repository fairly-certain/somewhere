//! Composition-level context-boundary guards for `swd`:
//! - Strict `contexts.<ctx>.providers` ID validation and single-context ownership for
//!   bundle-backed provider instances (while allowing compiled-in host providers such as
//!   `local` to appear in multiple contexts' allowlists).
//! - Dispatch-time `CapabilityDecl.effect` wrappers enforcing provider-instance ownership and
//!   allowlist isolation before invoking any provider handler.
//! - Dispatch-time `access.grant.v1` / `access.revoke.v1` wrappers preventing delegated
//!   `default`-context runs or sibling contexts from mutating another context's bundle grants.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;
use sw_compute::InstanceId;
use sw_config::{Config, ContextBoundary};
use sw_core::Composer;
use sw_kernel::{
    CapabilityDecl, Code, Disposition, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Interacted, InteractionReply, ProviderClass, QualifiedBulkhead, Reason, Receipt, Reconcilable,
};

use crate::SwdError;

const BOUNDARY_REASON: Reason = Reason::new("SW_CONTEXT_BOUNDARY_VIOLATION");

fn boundary_error(message: String) -> EffectError {
    EffectError::new(Code::Failed, BOUNDARY_REASON, message)
}

/// Validates `contexts.<ctx>.providers`:
/// 1. Rejects empty, whitespace-padded, or malformed `InstanceId` entries.
/// 2. Rejects any provider instance claimed by multiple contexts unless that instance resolves
///    to a compiled-in non-bundle host provider kind (e.g. `local` Firecracker/Apple/test kind).
pub(crate) fn validate_provider_ownership_with_kinds(
    config: &Config,
    compiled_kinds: &BTreeSet<&str>,
    bundle_kinds: &BTreeSet<&str>,
) -> Result<(), SwdError> {
    let mut owners: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (ctx_name, cfg) in &config.contexts {
        for raw_id in &cfg.providers {
            if raw_id.trim() != raw_id || InstanceId::new(raw_id.clone()).is_err() {
                return Err(SwdError::Config {
                    reason: "SW_CONFIG_VALIDATION_FAILED",
                    message: format!(
                        "context {ctx_name:?} lists invalid compute provider instance ID {raw_id:?}"
                    ),
                });
            }
            owners
                .entry(raw_id.as_str())
                .or_default()
                .insert(ctx_name.as_str());
        }
    }
    for (instance_id, ctx_names) in owners {
        if ctx_names.len() <= 1 {
            continue;
        }
        let is_compiled_non_bundle = config.instances.iter().any(|spec| {
            spec.id == instance_id
                && compiled_kinds.contains(spec.kind.as_str())
                && !bundle_kinds.contains(spec.kind.as_str())
        });
        if !is_compiled_non_bundle {
            let names: Vec<&str> = ctx_names.into_iter().collect();
            return Err(SwdError::Config {
                reason: "SW_CONFIG_VALIDATION_FAILED",
                message: format!(
                    "compute provider instance {instance_id:?} is claimed by multiple contexts ({}); each non-local/bundle provider instance may belong to at most one context",
                    names.join(", ")
                ),
            });
        }
    }
    Ok(())
}

/// Wraps registered capabilities on `composer` to enforce context-boundary isolation:
/// - `access.grant.v1` / `access.revoke.v1`: blocks cross-context and delegated `default`
///   mutations of `#ctx:<other>` bundle principals.
/// - Provider-instance capabilities: when `config.contexts` declares provider bindings, checks
///   both exclusive owner isolation and the calling context's `providers` allowlist before the
///   inner effect handler runs.
pub(crate) fn enforce_capability_context_boundaries(composer: &mut Composer, config: &Config) {
    let has_provider_bindings = config.contexts.values().any(|c| !c.providers.is_empty());
    let known_instances: Arc<BTreeSet<String>> = Arc::new(
        composer
            .instances()
            .map(|i| i.id.as_str().to_owned())
            .chain(
                config
                    .contexts
                    .values()
                    .flat_map(|c| c.providers.iter().cloned()),
            )
            .collect(),
    );
    let shared_config = Arc::new(config.clone());

    composer.wrap_capabilities(|decl| {
        if matches!(
            decl.name.as_str(),
            sw_names::ACCESS_GRANT_V1 | sw_names::ACCESS_REVOKE_V1
        ) {
            wrap_decl(decl, Arc::new(GrantPrincipalGuard));
        }
        if has_provider_bindings {
            let has_instance_arg = decl.input.value().pointer("/properties/instance").is_some();
            if decl.instance.is_some()
                || decl.bulkhead.is_some()
                || known_instances.contains(&decl.provider)
                || has_instance_arg
            {
                let guard = Arc::new(ProviderBoundaryGuard {
                    config: shared_config.clone(),
                    known_instances: known_instances.clone(),
                    instance_pointer: decl.instance.clone(),
                    has_instance_arg,
                    bulkhead: decl.bulkhead.clone(),
                });
                wrap_decl(decl, guard);
            }
        }
    });
}

trait CallGuard: Send + Sync + 'static {
    fn check(&self, call: EffectCall<'_>) -> Result<(), EffectError>;
}

struct GrantPrincipalGuard;

impl CallGuard for GrantPrincipalGuard {
    fn check(&self, call: EffectCall<'_>) -> Result<(), EffectError> {
        let Some(principal) = call.arguments.pointer("/principal").and_then(Value::as_str) else {
            return Ok(());
        };
        let Some(principal_ctx) = crate::contexts::bundle_principal_context(principal) else {
            return Ok(());
        };
        if call.context.is_default() {
            if call.delegation.is_some() && !principal_ctx.is_default() {
                return Err(boundary_error(format!(
                    "delegated call in default context cannot mutate access grant for principal {principal:?} owned by context {:?}",
                    principal_ctx.as_str()
                )));
            }
            return Ok(());
        }
        if *call.context != principal_ctx {
            return Err(boundary_error(format!(
                "context {:?} cannot mutate access grant for principal {principal:?} owned by context {:?}",
                call.context.as_str(),
                principal_ctx.as_str()
            )));
        }
        Ok(())
    }
}

struct ProviderBoundaryGuard {
    config: Arc<Config>,
    known_instances: Arc<BTreeSet<String>>,
    instance_pointer: Option<String>,
    has_instance_arg: bool,
    bulkhead: Option<QualifiedBulkhead>,
}

impl ProviderBoundaryGuard {
    fn target_instances<'a>(&'a self, call: EffectCall<'a>) -> Vec<&'a str> {
        let mut targets: Vec<&'a str> = Vec::new();
        let mut push = |id: &'a str| {
            if !id.is_empty() && !targets.contains(&id) {
                targets.push(id);
            }
        };
        if let Some(ptr) = &self.instance_pointer
            && let Some(id) = call
                .arguments
                .pointer(ptr)
                .and_then(Value::as_str)
                .map(str::trim)
        {
            push(id);
        }
        if self.has_instance_arg
            && let Some(id) = call
                .arguments
                .pointer("/instance")
                .and_then(Value::as_str)
                .map(str::trim)
        {
            push(id);
        }
        if let Some(qb) = &self.bulkhead
            && let Some(raw) = call.arguments.pointer(&qb.pointer).and_then(Value::as_str)
            && let Some((qualifier, _)) = raw.split_once('/')
        {
            if let Some(mapped) = qb.instances.get(qualifier) {
                push(mapped.as_str());
            } else if self.known_instances.contains(qualifier) {
                push(qualifier);
            }
        }
        if targets.is_empty()
            && !call.provider.is_empty()
            && self.known_instances.contains(call.provider)
        {
            targets.push(call.provider);
        }
        targets
    }
}

impl CallGuard for ProviderBoundaryGuard {
    fn check(&self, call: EffectCall<'_>) -> Result<(), EffectError> {
        let targets = self.target_instances(call);
        for instance_id in targets {
            if let Some(owner_ctx) =
                crate::contexts::context_for_provider(&self.config.contexts, instance_id)
            {
                let allowed = *call.context == owner_ctx
                    || (call.context.is_default() && call.delegation.is_none());
                if !allowed {
                    return Err(boundary_error(format!(
                        "context {:?} cannot access compute provider instance {instance_id:?} owned by context {:?}",
                        call.context.as_str(),
                        owner_ctx.as_str()
                    )));
                }
            }
            if (!call.context.is_default() || call.delegation.is_some())
                && let Some(boundary) =
                    ContextBoundary::from_config(call.context.as_str(), &self.config)
            {
                boundary
                    .check_provider(instance_id)
                    .map_err(|e| boundary_error(e.message))?;
            }
        }
        Ok(())
    }
}

struct GuardedExecute {
    inner: Arc<dyn Execute>,
    guard: Arc<dyn CallGuard>,
}

impl Execute for GuardedExecute {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        if let Err(err) = self.guard.check(call) {
            return Box::pin(async move { Err(err) });
        }
        self.inner.execute(call)
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        if let Err(err) = self.guard.check(call) {
            return Box::pin(async move { Err(err) });
        }
        self.inner.interact(call, latest)
    }
}

struct GuardedReconcilable {
    inner: Arc<dyn Reconcilable>,
    guard: Arc<dyn CallGuard>,
}

impl Execute for GuardedReconcilable {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        if let Err(err) = self.guard.check(call) {
            return Box::pin(async move { Err(err) });
        }
        self.inner.execute(call)
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        if let Err(err) = self.guard.check(call) {
            return Box::pin(async move { Err(err) });
        }
        self.inner.interact(call, latest)
    }
}

impl Reconcilable for GuardedReconcilable {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        if let Err(err) = self.guard.check(call) {
            return Box::pin(async move { Err(err) });
        }
        self.inner.reconcile(call)
    }

    fn class(&self, arguments: &Value) -> ProviderClass {
        self.inner.class(arguments)
    }
}

fn wrap_decl(decl: &mut CapabilityDecl, guard: Arc<dyn CallGuard>) {
    let wrapped = match &decl.effect {
        Effect::RepeatableRead(inner) => Effect::RepeatableRead(Arc::new(GuardedExecute {
            inner: inner.clone(),
            guard,
        })),
        Effect::IdempotentWrite(inner) => Effect::IdempotentWrite(Arc::new(GuardedExecute {
            inner: inner.clone(),
            guard,
        })),
        Effect::NonReplayable(inner) => Effect::NonReplayable(Arc::new(GuardedExecute {
            inner: inner.clone(),
            guard,
        })),
        Effect::ReconcilableWrite(inner) => {
            Effect::ReconcilableWrite(Arc::new(GuardedReconcilable {
                inner: inner.clone(),
                guard,
            }))
        }
    };
    decl.effect = wrapped;
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_config::{ContextConfig, InstanceSpec};

    #[test]
    fn validate_provider_ownership_rejects_malformed_ids_and_allows_compiled_local() {
        let mut cfg = Config::default();
        cfg.instances.push(InstanceSpec {
            id: "local".into(),
            kind: "firecracker".into(),
            configuration: serde_json::json!({}),
            placement: Default::default(),
        });
        cfg.contexts.insert(
            "personal".into(),
            ContextConfig {
                providers: vec!["local".into()],
                ..ContextConfig::default()
            },
        );
        cfg.contexts.insert(
            "work".into(),
            ContextConfig {
                providers: vec!["local".into()],
                ..ContextConfig::default()
            },
        );
        let compiled = BTreeSet::from(["firecracker", "apple"]);
        let bundles = BTreeSet::from(["mockcloud"]);
        validate_provider_ownership_with_kinds(&cfg, &compiled, &bundles)
            .expect("compiled local host provider may be shared in multiple contexts' allowlists");

        // Whitespace-padded ID must fail closed.
        let mut bad = Config::default();
        bad.contexts.insert(
            "work".into(),
            ContextConfig {
                providers: vec![" gcp-work ".into()],
                ..ContextConfig::default()
            },
        );
        let err = validate_provider_ownership_with_kinds(&bad, &compiled, &bundles)
            .expect_err("whitespace-padded provider ID must fail");
        assert!(matches!(
            err,
            SwdError::Config {
                reason: "SW_CONFIG_VALIDATION_FAILED",
                ..
            }
        ));

        // Bundle-backed provider claimed by two contexts must fail closed.
        let mut bundle_cfg = Config::default();
        bundle_cfg.instances.push(InstanceSpec {
            id: "cloud-shared".into(),
            kind: "mockcloud".into(),
            configuration: serde_json::json!({}),
            placement: Default::default(),
        });
        bundle_cfg.contexts.insert(
            "personal".into(),
            ContextConfig {
                providers: vec!["cloud-shared".into()],
                ..ContextConfig::default()
            },
        );
        bundle_cfg.contexts.insert(
            "work".into(),
            ContextConfig {
                providers: vec!["cloud-shared".into()],
                ..ContextConfig::default()
            },
        );
        let err = validate_provider_ownership_with_kinds(&bundle_cfg, &compiled, &bundles)
            .expect_err("bundle-backed provider claimed by two contexts must fail");
        assert!(matches!(
            err,
            SwdError::Config {
                reason: "SW_CONFIG_VALIDATION_FAILED",
                ..
            }
        ));
    }
}
