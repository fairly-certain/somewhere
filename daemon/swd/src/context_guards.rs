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

use serde_json::{Value, json};
use sw_compute::InstanceId;
use sw_config::{Config, ContextBoundary};
use sw_core::Composer;
use sw_kernel::{
    CapabilityDecl, Code, ContextId, Disposition, Effect, EffectCall, EffectError, EffectFuture,
    Execute, Interacted, InteractionReply, ProviderClass, QualifiedBulkhead, Reason, Receipt,
    Reconcilable,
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

/// Reusable provider context-boundary policy shared by capability dispatch guards,
/// `FastReads`, and `providers.observe.v1` filtering.
#[derive(Debug, Clone)]
pub(crate) struct ProviderBoundaryPolicy {
    config: Arc<Config>,
    known_instances: Arc<BTreeSet<String>>,
    kind_instances: Arc<BTreeMap<String, Vec<String>>>,
}

impl ProviderBoundaryPolicy {
    pub(crate) fn from_composer(composer: &Composer, config: &Config) -> Self {
        let mut known = BTreeSet::new();
        let mut by_kind: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut add_kind = |kind: &str, id: &str| {
            let list = by_kind.entry(kind.to_owned()).or_default();
            if !list.iter().any(|existing| existing == id) {
                list.push(id.to_owned());
            }
        };
        for inst in composer.instances() {
            let id = inst.id.as_str();
            known.insert(id.to_owned());
            add_kind(inst.kind.as_str(), id);
        }
        for spec in &config.instances {
            known.insert(spec.id.clone());
            add_kind(&spec.kind, &spec.id);
        }
        for ctx in config.contexts.values() {
            for provider_id in &ctx.providers {
                known.insert(provider_id.clone());
            }
        }
        Self {
            config: Arc::new(config.clone()),
            known_instances: Arc::new(known),
            kind_instances: Arc::new(by_kind),
        }
    }

    pub(crate) fn has_provider_bindings(&self) -> bool {
        self.config
            .contexts
            .values()
            .any(|c| !c.providers.is_empty())
    }

    pub(crate) fn contains_instance(&self, id: &str) -> bool {
        self.known_instances.contains(id)
    }

    /// Checks whether `(context, delegated)` may access `instance_id`.
    pub(crate) fn check_instance(
        &self,
        context: &ContextId,
        delegated: bool,
        instance_id: &str,
    ) -> Result<(), EffectError> {
        if !self.has_provider_bindings() {
            return Ok(());
        }
        if let Some(owner_ctx) =
            crate::contexts::context_for_provider(&self.config.contexts, instance_id)
        {
            let allowed = *context == owner_ctx || (context.is_default() && !delegated);
            if !allowed {
                return Err(boundary_error(format!(
                    "context {:?} cannot access compute provider instance {instance_id:?} owned by context {:?}",
                    context.as_str(),
                    owner_ctx.as_str()
                )));
            }
        }
        if (!context.is_default() || delegated)
            && let Some(boundary) = ContextBoundary::from_config(context.as_str(), &self.config)
        {
            boundary
                .check_provider(instance_id)
                .map_err(|e| boundary_error(e.message))?;
        }
        Ok(())
    }

    pub(crate) fn allows_instance(
        &self,
        context: &ContextId,
        delegated: bool,
        instance_id: &str,
    ) -> bool {
        self.check_instance(context, delegated, instance_id).is_ok()
    }

    /// Checks provider context boundaries for a capability or fast-read call's arguments:
    /// 1. If an explicit `instance_pointer` or `/instance` argument is non-empty, checks ONLY
    ///    those explicit instance ID(s).
    /// 2. Otherwise inspects `<qualifier>/<name>` prefixes at `bulkhead.pointer` and `/machine`:
    ///    checks `known_instances.contains(qualifier)` FIRST (explicit `instance_id`), and ONLY
    ///    when `qualifier` is not a known instance ID treats it as a provider `kind` (requiring
    ///    at least one configured instance of that `kind` to be accessible in `(context, delegated)`).
    /// 3. Otherwise falls back to `default_provider` when present and known.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_call_arguments<'a>(
        &self,
        context: &ContextId,
        delegated: bool,
        arguments: &'a Value,
        instance_pointer: Option<&str>,
        has_instance_arg: bool,
        has_machine_arg: bool,
        bulkhead: Option<&QualifiedBulkhead>,
        default_provider: Option<&str>,
    ) -> Result<(), EffectError> {
        if !self.has_provider_bindings() {
            return Ok(());
        }
        let mut explicit: Vec<&'a str> = Vec::new();
        let mut push_explicit = |id: &'a str| {
            let id = id.trim();
            if !id.is_empty() && !explicit.contains(&id) {
                explicit.push(id);
            }
        };
        if let Some(ptr) = instance_pointer
            && let Some(id) = arguments.pointer(ptr).and_then(Value::as_str)
        {
            push_explicit(id);
        }
        if has_instance_arg && let Some(id) = arguments.pointer("/instance").and_then(Value::as_str)
        {
            push_explicit(id);
        }
        if !explicit.is_empty() {
            for instance_id in explicit {
                self.check_instance(context, delegated, instance_id)?;
            }
            return Ok(());
        }

        let mut saw_qualifier = false;
        let mut check_qualified = |raw: &str| -> Result<(), EffectError> {
            let trimmed = raw.trim();
            let Some((qualifier, _)) = trimmed.split_once('/') else {
                return Ok(());
            };
            let qualifier = qualifier.trim();
            if qualifier.is_empty() {
                return Ok(());
            }
            saw_qualifier = true;
            if self.known_instances.contains(qualifier) {
                return self.check_instance(context, delegated, qualifier);
            }
            let mut candidates: Vec<&str> = Vec::new();
            if let Some(by_kind) = self.kind_instances.get(qualifier) {
                for id in by_kind {
                    candidates.push(id.as_str());
                }
            }
            if let Some(qb) = bulkhead
                && let Some(mapped) = qb.instances.get(qualifier)
                && !candidates.contains(&mapped.as_str())
            {
                candidates.push(mapped.as_str());
            }
            if !candidates.is_empty()
                && !candidates
                    .iter()
                    .any(|id| self.allows_instance(context, delegated, id))
            {
                return Err(boundary_error(format!(
                    "context {:?} cannot access any compute provider instance of kind {qualifier:?}",
                    context.as_str()
                )));
            }
            Ok(())
        };

        if let Some(qb) = bulkhead
            && let Some(raw) = arguments.pointer(&qb.pointer).and_then(Value::as_str)
        {
            check_qualified(raw)?;
        }
        if has_machine_arg
            && bulkhead.is_none_or(|qb| qb.pointer != "/machine")
            && let Some(raw) = arguments.pointer("/machine").and_then(Value::as_str)
        {
            check_qualified(raw)?;
        }

        if !saw_qualifier
            && let Some(provider) = default_provider
            && !provider.is_empty()
            && self.known_instances.contains(provider)
        {
            self.check_instance(context, delegated, provider)?;
        }
        Ok(())
    }
}

/// Wraps registered capabilities on `composer` to enforce context-boundary isolation:
/// - `access.grant.v1` / `access.revoke.v1`: blocks cross-context and delegated `default`
///   mutations of `#ctx:<other>` bundle principals.
/// - `providers.observe.v1`: scopes live `economics.observe` probes and filters output rows to
///   provider instances permitted in the caller's Context.
/// - Provider-instance and workspace `/machine` capabilities: when `config.contexts` declares
///   provider bindings, checks both exclusive owner isolation and the calling context's
///   `providers` allowlist before the inner effect handler runs.
pub(crate) fn enforce_capability_context_boundaries(composer: &mut Composer, config: &Config) {
    let policy = ProviderBoundaryPolicy::from_composer(composer, config);
    let has_provider_bindings = policy.has_provider_bindings();

    composer.wrap_capabilities(|decl| {
        if matches!(
            decl.name.as_str(),
            sw_names::ACCESS_GRANT_V1 | sw_names::ACCESS_REVOKE_V1
        ) {
            wrap_decl(decl, Arc::new(GrantPrincipalGuard));
        }
        if has_provider_bindings {
            if decl.name.as_str() == sw_names::PROVIDERS_OBSERVE_V1 {
                wrap_providers_observe(decl, policy.clone());
                return;
            }
            let has_instance_arg = decl.input.value().pointer("/properties/instance").is_some();
            let has_machine_arg = decl.input.value().pointer("/properties/machine").is_some();
            if decl.instance.is_some()
                || decl.bulkhead.is_some()
                || policy.contains_instance(&decl.provider)
                || has_instance_arg
                || has_machine_arg
            {
                let guard = Arc::new(ProviderBoundaryGuard {
                    policy: policy.clone(),
                    instance_pointer: decl.instance.clone(),
                    has_instance_arg,
                    has_machine_arg,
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
    policy: ProviderBoundaryPolicy,
    instance_pointer: Option<String>,
    has_instance_arg: bool,
    has_machine_arg: bool,
    bulkhead: Option<QualifiedBulkhead>,
}

impl CallGuard for ProviderBoundaryGuard {
    fn check(&self, call: EffectCall<'_>) -> Result<(), EffectError> {
        self.policy.check_call_arguments(
            call.context,
            call.delegation.is_some(),
            call.arguments,
            self.instance_pointer.as_deref(),
            self.has_instance_arg,
            self.has_machine_arg,
            self.bulkhead.as_ref(),
            Some(call.provider),
        )
    }
}

struct ProvidersObserveGuard {
    inner: Arc<dyn Execute>,
    policy: ProviderBoundaryPolicy,
}

fn filter_providers_output(
    output: &mut serde_json::Map<String, Value>,
    allow: &(dyn Fn(&str) -> bool + Send + Sync),
) -> (usize, usize) {
    let mut healthy = 0usize;
    let mut total = 0usize;
    if let Some(Value::Array(rows)) = output.get_mut("providers") {
        rows.retain(|row| {
            row.get("instance")
                .and_then(Value::as_str)
                .is_some_and(allow)
        });
        total = rows.len();
        healthy = rows
            .iter()
            .filter(|row| row.get("health").and_then(Value::as_str) == Some("ok"))
            .count();
    }
    for key in ["alerts", "alert_states", "quota_mismatches"] {
        if let Some(Value::Array(rows)) = output.get_mut(key) {
            rows.retain(|row| {
                row.get("instance")
                    .and_then(Value::as_str)
                    .is_some_and(allow)
            });
        }
    }
    (healthy, total)
}

fn filter_providers_receipt(receipt: &mut Receipt, allow: &(dyn Fn(&str) -> bool + Send + Sync)) {
    let (healthy, total) = filter_providers_output(&mut receipt.output, allow);
    receipt.summary = format!("{healthy} of {total} provider instances are healthy.");
    if let Some(native) = receipt.native.as_object_mut() {
        native.insert("instances".into(), json!(total));
    }
}

impl Execute for ProvidersObserveGuard {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        if call.context.is_default() && call.delegation.is_none() {
            return self.inner.execute(call);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let delegated = call.delegation.is_some();
        let filter: sw_extensions::provider::ObserveFilter =
            Arc::new(move |id: &str| policy.allows_instance(&ctx, delegated, id));
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut receipt = sw_extensions::provider::scope_provider_observe(
                filter.clone(),
                inner.execute(call),
            )
            .await?;
            filter_providers_receipt(&mut receipt, filter.as_ref());
            Ok(receipt)
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        if call.context.is_default() && call.delegation.is_none() {
            return self.inner.interact(call, latest);
        }
        let policy = self.policy.clone();
        let ctx = call.context.clone();
        let delegated = call.delegation.is_some();
        let filter: sw_extensions::provider::ObserveFilter =
            Arc::new(move |id: &str| policy.allows_instance(&ctx, delegated, id));
        let inner = self.inner.clone();
        Box::pin(async move {
            let mut interacted = sw_extensions::provider::scope_provider_observe(
                filter.clone(),
                inner.interact(call, latest),
            )
            .await?;
            match &mut interacted {
                Interacted::Done(receipt) => filter_providers_receipt(receipt, filter.as_ref()),
                Interacted::Stepped(stepped) => {
                    filter_providers_receipt(&mut stepped.0, filter.as_ref());
                }
                Interacted::Checked(checked) => {
                    let (healthy, total) =
                        filter_providers_output(&mut checked.output, filter.as_ref());
                    checked.summary =
                        format!("{healthy} of {total} provider instances are healthy.");
                }
                Interacted::Ask(_) | Interacted::Await(_) => {}
            }
            Ok(interacted)
        })
    }
}

fn wrap_providers_observe(decl: &mut CapabilityDecl, policy: ProviderBoundaryPolicy) {
    let wrapped = match &decl.effect {
        Effect::RepeatableRead(inner) => Effect::RepeatableRead(Arc::new(ProvidersObserveGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::IdempotentWrite(inner) => {
            Effect::IdempotentWrite(Arc::new(ProvidersObserveGuard {
                inner: inner.clone(),
                policy,
            }))
        }
        Effect::NonReplayable(inner) => Effect::NonReplayable(Arc::new(ProvidersObserveGuard {
            inner: inner.clone(),
            policy,
        })),
        Effect::ReconcilableWrite(_) => return,
    };
    decl.effect = wrapped;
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

    #[test]
    fn provider_boundary_policy_precedence_and_workspace_machine_qualifier() {
        let mut cfg = Config::default();
        cfg.instances.push(InstanceSpec {
            id: "mockcloud-personal".into(),
            kind: "mockcloud".into(),
            configuration: json!({}),
            placement: Default::default(),
        });
        cfg.instances.push(InstanceSpec {
            id: "mockcloud-work".into(),
            kind: "mockcloud".into(),
            configuration: json!({}),
            placement: Default::default(),
        });
        cfg.instances.push(InstanceSpec {
            id: "local".into(),
            kind: "firecracker".into(),
            configuration: json!({}),
            placement: Default::default(),
        });
        cfg.contexts.insert(
            "personal".into(),
            ContextConfig {
                providers: vec!["mockcloud-personal".into()],
                ..ContextConfig::default()
            },
        );
        cfg.contexts.insert(
            "work".into(),
            ContextConfig {
                providers: vec!["mockcloud-work".into()],
                ..ContextConfig::default()
            },
        );

        let composer = Composer::new();
        let policy = ProviderBoundaryPolicy::from_composer(&composer, &cfg);
        let personal: ContextId = "personal".parse().expect("personal");
        let work: ContextId = "work".parse().expect("work");
        let qb = QualifiedBulkhead {
            pointer: "/machine".into(),
            instances: BTreeMap::from([
                ("mockcloud".into(), "mockcloud-personal".into()),
                ("mockcloud-personal".into(), "mockcloud-personal".into()),
                ("mockcloud-work".into(), "mockcloud-work".into()),
                ("firecracker".into(), "local".into()),
                ("local".into(), "local".into()),
            ]),
        };

        // 1. Explicit `/instance` takes precedence over kind qualifier mapping in bulkhead.
        policy
            .check_call_arguments(
                &work,
                false,
                &json!({"machine": "mockcloud/box", "instance": "mockcloud-work"}),
                Some("/instance"),
                true,
                true,
                Some(&qb),
                Some("local"),
            )
            .expect("explicit /instance owned by work must succeed even when bulkhead maps kind to personal");

        // 2. Kind qualifier without explicit `/instance` succeeds when ANY instance of that kind is accessible.
        policy
            .check_call_arguments(
                &work,
                false,
                &json!({"machine": "mockcloud/box"}),
                Some("/instance"),
                true,
                true,
                Some(&qb),
                Some("local"),
            )
            .expect("kind qualifier with an accessible work instance must succeed");

        // 3. Kind qualifier with NO accessible instance in context is refused.
        let err = policy
            .check_call_arguments(
                &work,
                false,
                &json!({"machine": "firecracker/box"}),
                Some("/instance"),
                true,
                true,
                Some(&qb),
                Some("local"),
            )
            .expect_err("firecracker kind has no work-accessible instance");
        assert_eq!(err.reason, BOUNDARY_REASON);

        // 4. Workspace `/machine` with explicit cross-context instance qualifier (no bulkhead) is refused.
        let err = policy
            .check_call_arguments(
                &personal,
                false,
                &json!({"machine": "mockcloud-work/box", "paths": ["README.md"]}),
                None,
                true,
                true,
                None,
                Some("mockcloud-personal"),
            )
            .expect_err("workspace /machine targeting mockcloud-work from personal must fail");
        assert_eq!(err.reason, BOUNDARY_REASON);

        // 5. Unqualified workspace `/machine` falls back to default_provider and enforces its boundary.
        let err = policy
            .check_call_arguments(
                &personal,
                false,
                &json!({"machine": "box", "paths": ["README.md"]}),
                None,
                true,
                true,
                None,
                Some("local"),
            )
            .expect_err(
                "unqualified workspace call falling back to disallowed local host must fail",
            );
        assert_eq!(err.reason, BOUNDARY_REASON);
    }
}
