//! Host-level workspace context observation (`host.contexts.observe.v1`) and the
//! `contexts` View (`sw://views/contexts`) registered on adapter `"forged"`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
#[cfg(test)]
use sw_compute::SecretReader;
use sw_config::{Config, ContextConfig, resolve_context};
use sw_core::{Composer, StartRead};
use sw_family_access::{Access, Answer, Ask};
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, Reason, Receipt, SchemaDoc, ViewDecl,
};

use crate::SwdError;
use crate::serve::Paths;

/// The capability and its View.
pub const CAPABILITY: &str = "host.contexts.observe.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name, which it registers; forge-names is generated from its declaration
pub const VIEW: &str = "contexts";

const INPUT: &str = r#"{"type":"object","properties":{"cwd":{"type":"string","description":"Optional working directory used to resolve directory-scoped contexts"}},"additionalProperties":false}"#;
const OUTPUT: &str = r#"{"type":"object","properties":{"active":{"type":"string"},"source":{"type":"string"},"contexts":{"type":"array"}}}"#;

/// Returns the configured Context allow-list (plus `"default"`) when `config.contexts` is
/// non-empty, or `None` when no named contexts are configured.
pub(crate) fn allowed_set(config: &Config) -> Option<BTreeSet<ContextId>> {
    if config.contexts.is_empty() {
        return None;
    }
    let mut set: BTreeSet<ContextId> = config
        .contexts
        .keys()
        .filter_map(|name| name.parse().ok())
        .collect();
    set.insert(ContextId::default());
    Some(set)
}

/// Resolves the active context from an explicit per-call override (when non-default),
/// `SOMEWHERE_CONTEXT`, `<config_dir>/active-context`, and `default_context` in `config`.
pub(crate) fn resolve_call_context(
    explicit: Option<&str>,
    config_path: &Path,
    config: &Config,
    cwd: Option<&Path>,
) -> Result<sw_config::ResolvedContext, sw_config::ConfigError> {
    let config_dir = config_path.parent().unwrap_or(Path::new("."));
    let env_val = std::env::var("SOMEWHERE_CONTEXT").ok();
    resolve_context(explicit, env_val.as_deref(), cwd, config_dir, config)
}

/// Resolves the active context from `SOMEWHERE_CONTEXT`, `<config_dir>/active-context`, and
/// `default_context` in `config`.
pub(crate) fn active_context(
    config_path: &Path,
    config: &Config,
    cwd: Option<&Path>,
) -> Result<sw_config::ResolvedContext, sw_config::ConfigError> {
    resolve_call_context(None, config_path, config, cwd)
}

/// Widens the `principal` input-schema pattern of `access.grant.v1` and `access.revoke.v1` so
/// Context- and authority-scoped bundle principals (`bundle:<id>@<64-hex>#ctx:<ctx>[#auth:<16-hex>]`)
/// are admitted alongside default-Context bundle principals. Fails closed if either capability
/// is missing or its pattern no longer matches the expected schema.
pub(crate) fn allow_scoped_bundle_principals(composer: &mut Composer) -> Result<(), SwdError> {
    const BARE_PATTERN: &str = r"^bundle:[a-z][a-z0-9-]*@[0-9a-f]{64}$";
    const SCOPED_PATTERN: &str = r"^bundle:[a-z][a-z0-9-]*@[0-9a-f]{64}(?:#ctx:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)?(?:#auth:[0-9a-f]{16})?$";
    for cap in [sw_names::ACCESS_GRANT_V1, sw_names::ACCESS_REVOKE_V1] {
        let mut seen = false;
        let mut matched = false;
        composer
            .update_input_schema(cap, |schema| {
                seen = true;
                if let Some(slot) = schema.pointer_mut("/properties/principal/pattern") {
                    match slot.as_str() {
                        Some(BARE_PATTERN) => {
                            *slot = Value::String(SCOPED_PATTERN.to_owned());
                            matched = true;
                        }
                        Some(SCOPED_PATTERN) => {
                            matched = true;
                        }
                        _ => {}
                    }
                }
            })
            .map_err(|e| SwdError::Failed(format!("update {cap} schema: {e}")))?;
        if !seen || !matched {
            return Err(SwdError::Failed(format!(
                "{cap} missing expected /properties/principal/pattern for scoped bundle principals"
            )));
        }
    }
    Ok(())
}

/// Parses the Context suffix from a bundle broker principal (`bundle:<id>@<sha>#ctx:<ctx>[#auth:<hex>]`).
pub(crate) fn bundle_principal_context(principal: &str) -> Option<ContextId> {
    let rest = principal.strip_prefix("bundle:")?.split_once("#ctx:")?.1;
    let ctx_str = rest.split_once('#').map_or(rest, |(c, _)| c);
    ctx_str.parse().ok()
}

/// Returns the configured [`ContextId`] that uniquely owns compute provider `instance_id`.
pub(crate) fn context_for_provider(
    contexts: &BTreeMap<String, ContextConfig>,
    instance_id: &str,
) -> Option<ContextId> {
    let mut matches = contexts
        .iter()
        .filter(|(_, cfg)| cfg.providers.iter().any(|p| p == instance_id))
        .map(|(name, _)| name);
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    first.parse().ok()
}

/// Binds each configured context's destination allowlist and accounts namespace onto [`sw_family_access::Access`].
pub(crate) fn bind_access_contexts(access: &sw_family_access::Access, config: &Config) {
    bind_context_policies(access, &config.contexts);
}

/// Binds a map of configured contexts onto [`sw_family_access::Access`]. Every context
/// keeps `isolate: true` (North Star #2): two isolated contexts may still allow the same
/// destination name because grants, secrets, and destinations are scoped by `(ContextId, destination)`.
pub(crate) fn bind_context_policies(
    access: &sw_family_access::Access,
    contexts: &BTreeMap<String, ContextConfig>,
) {
    if contexts.is_empty() {
        return;
    }
    for (name, ctx) in contexts {
        access.bind_context(
            sw_family_access::ContextPolicy::new(name, ctx.destinations.clone())
                .with_accounts_namespace(ctx.effective_accounts_namespace(name)),
        );
    }
}

/// Resolves machine-family [`sw_family_machines::ContextOptions`] for the active context.
pub(crate) fn machine_context_options(
    config_path: &Path,
    config: &Config,
) -> sw_family_machines::ContextOptions {
    let resolved = active_context(config_path, config, None).ok();
    let ctx_cfg = resolved.as_ref().and_then(|r| r.config.as_ref());
    let workspace_dir = ctx_cfg
        .and_then(|c| c.workspace_dir.clone())
        .or_else(|| Some("/workspace".to_owned()));
    let idle_probe_ports = ctx_cfg
        .map(|c| c.idle_probe_ports.clone())
        .or_else(|| Some(Vec::new()));
    sw_family_machines::ContextOptions {
        recipe_runner: true,
        workspace_dir,
        idle_probe_ports,
    }
}

/// Resolves machine-family [`sw_family_machines::GuestUpgradeOptions`] for this daemon build.
pub(crate) fn machine_guest_upgrade_options() -> sw_family_machines::GuestUpgradeOptions {
    sw_family_machines::GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: option_env!("SOMEWHERE_VERSION")
            .filter(|v| !v.is_empty() && *v != "dev")
            .map(str::to_owned),
        evidence_path: None,
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveArgs {
    #[serde(default)]
    cwd: Option<String>,
}

pub(crate) struct TicketReloadHooks {
    pub(crate) store: crate::tickets::TicketContextStore,
    pub(crate) snapshots: Arc<crate::tickets::TicketSnapshots>,
    pub(crate) roles: Option<sw_extensions::Roles>,
    pub(crate) daemon: sw_core::DaemonSlot,
    pub(crate) follow_schedules: bool,
}

struct ObserveContexts {
    config_path: PathBuf,
    fallback_config: Config,
    allowed_contexts: sw_transport::AllowedContexts,
    tickets: Option<TicketReloadHooks>,
}

fn context_row(
    name: &str,
    ctx: &ContextConfig,
    active: bool,
    source: Option<sw_config::ContextSource>,
    config_dir: &Path,
) -> Value {
    let mut row = Map::new();
    row.insert("name".into(), json!(name));
    row.insert("active".into(), json!(active));
    if let Some(src) = source {
        row.insert("source".into(), json!(src));
    }
    row.insert("blueprint".into(), json!(ctx.blueprint));
    row.insert("directory".into(), json!(ctx.directory));
    row.insert(
        "vpn".into(),
        json!({
            "mode": ctx.vpn.mode.as_str(),
            "profile": ctx.vpn.profile,
        }),
    );
    row.insert("providers".into(), json!(ctx.providers));
    row.insert(
        "bundles_lock".into(),
        json!(
            ctx.effective_bundles_lock(name, config_dir)
                .display()
                .to_string()
        ),
    );
    row.insert(
        "accounts_namespace".into(),
        json!(ctx.effective_accounts_namespace(name)),
    );
    row.insert("destinations".into(), json!(ctx.destinations));
    Value::Object(row)
}

impl ObserveContexts {
    async fn observe(
        &self,
        cwd: Option<&Path>,
        call_context: &ContextId,
    ) -> Result<Receipt, EffectError> {
        let cfg = if self.config_path.is_file() {
            let loaded = crate::config::load(&self.config_path).map_err(|e| EffectError {
                code: Code::Failed,
                reason: Reason::new(e.reason),
                message: e.message,
                chain: Vec::new(),
                retryable: false,
            })?;
            self.allowed_contexts.replace(allowed_set(&loaded));
            if let Some(hooks) = &self.tickets {
                let next_map = crate::tickets::TicketContextMap::from_config(&loaded);
                let active: BTreeSet<ContextId> = loaded
                    .contexts
                    .keys()
                    .filter_map(|k| k.parse::<ContextId>().ok())
                    .collect();
                hooks
                    .store
                    .reload_and_prune(next_map, &hooks.snapshots, &active);
                if hooks.follow_schedules {
                    crate::tickets::reconcile_live_schedules(
                        &hooks.daemon,
                        &hooks.store,
                        hooks.roles.as_ref(),
                    )
                    .await?;
                }
            }
            loaded
        } else {
            self.fallback_config.clone()
        };
        let config_dir = self.config_path.parent().unwrap_or(Path::new("."));
        let explicit = (!call_context.is_default()).then_some(call_context.as_str());
        let resolved =
            resolve_call_context(explicit, &self.config_path, &cfg, cwd).map_err(|e| {
                EffectError {
                    code: Code::Failed,
                    reason: Reason::new(e.reason),
                    message: e.message,
                    chain: Vec::new(),
                    retryable: false,
                }
            })?;

        let mut rows = Vec::new();
        if cfg.contexts.is_empty() {
            let implicit = ContextConfig::default();
            rows.push(context_row(
                &resolved.name,
                &implicit,
                true,
                Some(resolved.source),
                config_dir,
            ));
        } else {
            for (name, ctx) in &cfg.contexts {
                let is_active = name == &resolved.name;
                rows.push(context_row(
                    name,
                    ctx,
                    is_active,
                    is_active.then_some(resolved.source),
                    config_dir,
                ));
            }
        }

        let mut output = Map::new();
        output.insert("active".into(), json!(resolved.name));
        output.insert("source".into(), json!(resolved.source));
        output.insert("contexts".into(), Value::Array(rows.clone()));
        Ok(Receipt {
            provider: sw_core::DAEMON_PROVIDER.into(),
            native: json!({"active": resolved.name, "count": rows.len()}),
            output,
            summary: format!(
                "Observed {} context(s); active: {}.",
                rows.len(),
                resolved.name
            ),
            resource_generation: None,
        })
    }
}

impl Execute for ObserveContexts {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: ObserveArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| EffectError {
                    code: Code::Failed,
                    reason: sw_kernel::reason::SW_INTENT_ARGUMENTS,
                    message: format!("invalid {CAPABILITY} arguments: {e}"),
                    chain: Vec::new(),
                    retryable: false,
                })?;
            let cwd = args
                .cwd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            self.observe(cwd.as_deref(), call.context).await
        })
    }
}

fn describe() -> Describe {
    Describe {
        summary: "Observe configured workspace contexts and resolve the active context into the contexts View.".into(),
        use_when: Some(
            "Never directly: swd populates this view at start and on context reads; read sw://views/contexts.".into(),
        ),
        avoid_when: None,
        prerequisites: vec![Prerequisite {
            name: "config.toml loaded by swd".into(),
            detail: None,
        }],
        example: Some(json!({})),
        arguments: sw_kernel::describe::arguments(&[(
            "cwd",
            "Optional working directory used to resolve directory-scoped contexts.",
        )]),
        cli: None,
    }
}

tokio::task_local! {
    static BROKER_SECRET_CONTEXT: ContextId;
}

pub(crate) fn active_broker_context() -> Option<ContextId> {
    BROKER_SECRET_CONTEXT.try_with(Clone::clone).ok()
}

pub use crate::secrets::ContextScopedSecrets;

/// Per-`(ContextId, destination)` isolation state held by [`crate::access::Brokered`].
#[derive(Debug, Default)]
pub(crate) struct BrokerContextGate {
    pub(crate) config_contexts: BTreeMap<String, ContextConfig>,
    principal_contexts: Mutex<BTreeMap<String, ContextId>>,
    grant_contexts: Mutex<BTreeSet<(ContextId, String, String)>>,
}

impl BrokerContextGate {
    pub(crate) fn bind_principal(&self, access: &Access, principal: &str, context: &ContextId) {
        self.principal_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(principal.to_owned(), context.clone());
        if !context.is_default() {
            access.bind_machine_context(principal, context.as_str());
        }
    }

    pub(crate) fn bind_grant(&self, principal: &str, destination: &str, context: &ContextId) {
        self.grant_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((
                context.clone(),
                principal.to_owned(),
                destination.to_owned(),
            ));
    }

    pub(crate) fn replace_grants_from_rows(&self, grants: &[(ContextId, Value)]) {
        let mut next = BTreeSet::new();
        for (fallback_ctx, grant) in grants {
            if grant.get("kind").and_then(Value::as_str) != Some("grant") {
                continue;
            }
            if grant.get("state").and_then(Value::as_str) != Some("active") {
                continue;
            }
            let ctx = grant
                .get("context")
                .and_then(Value::as_str)
                .or_else(|| {
                    grant
                        .get("key")
                        .and_then(Value::as_str)
                        .and_then(|k| k.strip_prefix("grant:ctx:"))
                        .and_then(|rest| rest.split_once('/'))
                        .map(|(c, _)| c)
                })
                .and_then(|s| s.parse::<ContextId>().ok())
                .unwrap_or_else(|| fallback_ctx.clone());
            if let (Some(principal), Some(dest)) = (
                grant.get("principal").and_then(Value::as_str),
                grant.get("destination").and_then(Value::as_str),
            ) {
                next.insert((ctx, principal.to_owned(), dest.to_owned()));
            }
        }
        *self
            .grant_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = next;
    }

    pub(crate) fn context_of(&self, access: &Access, principal: &str) -> ContextId {
        if let Some(ctx) = self
            .principal_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(principal)
            .cloned()
        {
            return ctx;
        }
        access
            .context_of(principal)
            .and_then(|s| s.parse().ok())
            .unwrap_or_default()
    }

    /// Resolves the Context for an incoming broker ask: uses the principal's bound context
    /// when known, else derives it from a unique active grant for `(principal, destination)`.
    pub(crate) fn context_of_ask(
        &self,
        access: &Access,
        principal: &str,
        destination: &str,
    ) -> ContextId {
        if let Some(ctx) = self
            .principal_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(principal)
            .cloned()
        {
            return ctx;
        }
        if let Some(ctx) = access.context_of(principal).and_then(|s| s.parse().ok()) {
            return ctx;
        }
        let guard = self
            .grant_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut matches = guard
            .iter()
            .filter(|(_, p, d)| p == principal && d == destination)
            .map(|(ctx, _, _)| ctx);
        let Some(first) = matches.next() else {
            return ContextId::default();
        };
        if matches.next().is_some() {
            ContextId::default()
        } else {
            first.clone()
        }
    }

    pub(crate) async fn decide(&self, access: &Access, context: &ContextId, ask: &Ask) -> Answer {
        let boundary = Reason::new("SW_CONTEXT_BOUNDARY_VIOLATION");
        if let Some(bound) = self
            .principal_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ask.principal)
            .cloned()
            && &bound != context
        {
            return Answer::Refuse {
                reason: boundary,
                message: format!(
                    "principal {} is bound to context {:?} and cannot use destination {:?} from context {:?}",
                    ask.principal,
                    bound.as_str(),
                    ask.destination,
                    context.as_str()
                ),
            };
        }
        let mismatched_grant_ctx = {
            let guard = self
                .grant_contexts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let has_own = guard.contains(&(
                context.clone(),
                ask.principal.clone(),
                ask.destination.clone(),
            ));
            if has_own {
                None
            } else {
                guard
                    .iter()
                    .find(|(ctx, p, d)| {
                        p == &ask.principal && d == &ask.destination && ctx != context
                    })
                    .map(|(ctx, _, _)| ctx.clone())
            }
        };
        if let Some(grant_ctx) = mismatched_grant_ctx {
            return Answer::Refuse {
                reason: boundary,
                message: format!(
                    "grant for destination {:?} was authorized in context {:?} and cannot be used from context {:?}",
                    ask.destination,
                    grant_ctx.as_str(),
                    context.as_str()
                ),
            };
        }
        if let Some(policy) = self.config_contexts.get(context.as_str())
            && !policy.destinations.is_empty()
            && !policy.destinations.iter().any(|d| d == &ask.destination)
        {
            return Answer::Refuse {
                reason: boundary,
                message: format!(
                    "destination {:?} is not allowed in context {:?}",
                    ask.destination,
                    context.as_str()
                ),
            };
        }
        BROKER_SECRET_CONTEXT
            .scope(context.clone(), access.decide_in_context(context, ask))
            .await
    }
}

/// Reads an unbounded View in `context` for background broker reconciliation.
pub(crate) async fn read_broker_view_in_context(
    daemon: &sw_core::Daemon,
    name: &str,
    context: ContextId,
) -> Vec<Value> {
    match daemon
        .view(sw_kernel::ViewRequest {
            view: name.into(),
            operation: None,
            budget: sw_kernel::Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context,
        })
        .await
    {
        Ok(page) => page.rows,
        Err(error) => {
            tracing::warn!(view = name, %error, "access.view_unread");
            Vec::new()
        }
    }
}

/// Reads an unbounded View in the default context for background broker reconciliation.
pub(crate) async fn read_broker_view(daemon: &sw_core::Daemon, name: &str) -> Vec<Value> {
    read_broker_view_in_context(daemon, name, ContextId::default()).await
}

/// Registers `host.contexts.observe.v1` and the `contexts` View on adapter `"forged"`,
/// updating `allowed_contexts` (and live ticket Context config/cache when attached) whenever
/// `config.toml` is re-read from disk.
pub(crate) fn register_with_tickets(
    composer: &mut Composer,
    paths: &Paths,
    config: &Config,
    allowed_contexts: sw_transport::AllowedContexts,
    tickets: Option<TicketReloadHooks>,
) -> Result<(), SwdError> {
    let bad = |e: &dyn std::fmt::Display| SwdError::Failed(format!("the contexts View: {e}"));
    let cap_name = CapabilityName::new(CAPABILITY).map_err(|e| bad(&e))?;
    let mut decl = CapabilityDecl::new(
        cap_name.clone(),
        SchemaDoc::parse(INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(ObserveContexts {
            config_path: paths.config.clone(),
            fallback_config: config.clone(),
            allowed_contexts,
            tickets,
        })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.timeout = SignedDuration::from_secs(10);
    decl.describe = describe();
    decl.publishes = vec![VIEW.into(), "operation".into()];
    composer.daemon_capability(decl);
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: VIEW.into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        cap_name.clone(),
        "/contexts",
    ));
    composer.at_start(StartRead {
        name: VIEW.into(),
        capability: cap_name,
        arguments: json!({}),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_provider_ownership(
        contexts: &BTreeMap<String, ContextConfig>,
    ) -> Result<(), SwdError> {
        let config = Config {
            contexts: contexts.clone(),
            ..Config::default()
        };
        crate::context_guards::validate_provider_ownership_with_kinds(
            &config,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
    }

    #[tokio::test]
    async fn observe_contexts_lists_configured_contexts_and_marks_active() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("forge.yaml");
        std::fs::write(
            &cfg_path,
            r#"
default_context: personal
contexts:
  work:
    blueprint: /opt/acme/work.env.ts
    vpn:
      mode: managed
      profile: work
    providers:
      - local
    destinations:
      - gitlab
  personal:
    blueprint: ./personal/forge.env.ts
    vpn:
      mode: none
    destinations:
      - github
"#,
        )
        .unwrap();
        let cfg = crate::config::load(&cfg_path).unwrap();
        let allowed = sw_transport::AllowedContexts::new(allowed_set(&cfg));
        let obs = ObserveContexts {
            config_path: cfg_path.clone(),
            fallback_config: cfg,
            allowed_contexts: allowed.clone(),
            tickets: None,
        };
        let receipt = obs
            .observe(None, &ContextId::default())
            .await
            .expect("observe");
        assert_eq!(receipt.output["active"], json!("personal"));
        let rows = receipt.output["contexts"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["name"], json!("personal"));
        assert_eq!(rows[0]["active"], json!(true));
        assert_eq!(rows[0]["vpn"]["mode"], json!("none"));
        assert_eq!(rows[0]["destinations"], json!(["github"]));
        assert_eq!(rows[1]["name"], json!("work"));
        assert_eq!(rows[1]["active"], json!(false));
        assert_eq!(rows[1]["vpn"]["profile"], json!("work"));
        assert_eq!(rows[1]["providers"], json!(["local"]));

        // Removing "work" from config.toml and observing again updates AllowedContexts live.
        let snap = allowed.snapshot().expect("allowed set");
        assert!(snap.contains(&"work".parse().unwrap()));
        std::fs::write(
            &cfg_path,
            "default_context: personal\ncontexts:\n  personal:\n    vpn:\n      mode: none\n",
        )
        .unwrap();
        let _ = obs
            .observe(None, &ContextId::default())
            .await
            .expect("re-observe");
        let snap2 = allowed.snapshot().expect("updated allowed set");
        assert!(!snap2.contains(&"work".parse().unwrap()));
        assert!(snap2.contains(&"personal".parse().unwrap()));
        assert!(snap2.contains(&ContextId::default()));
    }

    #[tokio::test]
    async fn observe_contexts_emits_implicit_default_when_unconfigured() {
        let dir = tempfile::tempdir().unwrap();
        let obs = ObserveContexts {
            config_path: dir.path().join("missing.yaml"),
            fallback_config: Config::default(),
            allowed_contexts: sw_transport::AllowedContexts::default(),
            tickets: None,
        };
        let receipt = obs
            .observe(None, &ContextId::default())
            .await
            .expect("observe");
        assert_eq!(receipt.output["active"], json!("default"));
        let rows = receipt.output["contexts"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["name"], json!("default"));
        assert_eq!(rows[0]["active"], json!(true));
        assert_eq!(rows[0]["accounts_namespace"], json!("default"));
    }

    #[test]
    fn machine_context_options_uses_generic_defaults_for_all_contexts() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("forge.yaml");
        std::fs::write(
            &cfg_path,
            "default_context: personal\ncontexts:\n  personal:\n    vpn:\n      mode: none\n  work:\n    vpn:\n      mode: managed\n      profile: work\n",
        )
        .unwrap();
        let cfg = crate::config::load(&cfg_path).unwrap();
        let personal = machine_context_options(&cfg_path, &cfg);
        assert!(personal.recipe_runner);
        assert_eq!(personal.workspace_dir.as_deref(), Some("/workspace"));
        assert_eq!(personal.idle_probe_ports, Some(Vec::new()));

        std::fs::write(dir.path().join("active-context"), "work\n").unwrap();
        let work = machine_context_options(&cfg_path, &cfg);
        assert!(work.recipe_runner);
        assert_eq!(work.workspace_dir.as_deref(), Some("/workspace"));
        assert_eq!(work.idle_probe_ports, Some(Vec::new()));
    }

    #[test]
    fn machine_guest_upgrade_options_enables_guest_upgrade() {
        let opts = machine_guest_upgrade_options();
        assert!(opts.guest_upgrade);
        assert_eq!(opts.evidence_path, None);
    }

    #[tokio::test]
    async fn context_scoped_secrets_fail_closed_and_prevent_namespace_collisions() {
        use sw_family_accounts::store::{Store, StoreError};
        use sw_family_accounts::values::{Environment, Values};

        #[derive(Debug)]
        struct MapStore(BTreeMap<String, String>);
        impl Store for MapStore {
            fn name(&self) -> &'static str {
                "map"
            }
            fn get<'a>(
                &'a self,
                account: &'a str,
                fields: &'a [&'a str],
            ) -> EffectFuture<'a, Result<Values, StoreError>> {
                let mut out = Values::new();
                for f in fields {
                    let key = format!("{account}/{f}");
                    if let Some(val) = self.0.get(&key) {
                        out.insert((*f).to_owned(), val.clone());
                    }
                }
                Box::pin(async move { Ok(out) })
            }
            fn set<'a>(
                &'a self,
                _account: &'a str,
                _values: &'a Values,
            ) -> EffectFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Ok(()) })
            }
        }

        #[derive(Debug)]
        struct MapEnv(BTreeMap<String, String>);
        impl Environment for MapEnv {
            fn var(&self, name: &str) -> Option<String> {
                self.0.get(name).cloned()
            }
            fn dotenv(&self, _name: &str) -> Option<String> {
                None
            }
        }

        let env = MapEnv(BTreeMap::from([
            ("GITHUB_TOKEN".into(), "host-default-secret".into()),
            (
                "SOMEWHERE_CTX_ACME_PROD_TOKEN".into(),
                "acme-prod-token".into(),
            ),
            (
                "SOMEWHERE_CTX__ACME_H_PROD__TOKEN".into(),
                "acme-hyphen-prod-token".into(),
            ),
        ]));
        let store = MapStore(BTreeMap::from([
            ("acme/prod-gh/token".into(), "acme-store-secret".into()),
            ("acme-prod/gh/token".into(), "acme-prod-store-secret".into()),
            (
                "acme-prod-gh/token".into(),
                "ambiguous-hyphen-secret".into(),
            ),
        ]));

        let mut contexts = BTreeMap::new();
        contexts.insert(
            "acme".into(),
            ContextConfig {
                destinations: vec!["github".into()],
                ..ContextConfig::default()
            },
        );
        contexts.insert(
            "acme-prod".into(),
            ContextConfig {
                destinations: vec!["github".into()],
                ..ContextConfig::default()
            },
        );
        contexts.insert(
            "legacy-opt-in".into(),
            ContextConfig {
                inherit_host_secrets: true,
                ..ContextConfig::default()
            },
        );

        let secrets = ContextScopedSecrets::new(
            crate::gcp_token::HostSecrets {
                environment: Arc::new(env),
                store: Arc::new(store),
            },
            contexts,
        );

        // (a) Default context reads host GITHUB_TOKEN.
        assert_eq!(
            secrets.secret("GITHUB_TOKEN").await.unwrap(),
            b"host-default-secret"
        );

        // (b) Non-default context WITHOUT accounts_namespace and WITHOUT inherit_host_secrets
        // MUST fail closed on un-namespaced host GITHUB_TOKEN.
        assert!(
            secrets
                .secret_in_context("acme", "GITHUB_TOKEN")
                .await
                .is_err(),
            "non-default context must not fall back to host GITHUB_TOKEN"
        );

        // (c) Unknown ad-hoc non-default context MUST fail closed on host GITHUB_TOKEN.
        assert!(
            secrets
                .secret_in_context("adhoc-unconfigured", "GITHUB_TOKEN")
                .await
                .is_err(),
            "unknown ad-hoc context must fail closed"
        );

        // (d) Explicit `inherit_host_secrets: true` permits fallback when opted in.
        assert_eq!(
            secrets
                .secret_in_context("legacy-opt-in", "GITHUB_TOKEN")
                .await
                .unwrap(),
            b"host-default-secret"
        );

        // (e) Injective env naming: `acme` + `PROD_TOKEN` vs `acme-prod` + `TOKEN` NEVER collide.
        assert_eq!(
            secrets
                .secret_in_context("acme", "PROD_TOKEN")
                .await
                .unwrap(),
            b"acme-prod-token"
        );
        assert_eq!(
            secrets
                .secret_in_context("acme-prod", "TOKEN")
                .await
                .unwrap(),
            b"acme-hyphen-prod-token"
        );
        // `acme-prod` must NEVER read `SOMEWHERE_CTX_ACME_PROD_TOKEN`!
        let only_acme_env = ContextScopedSecrets::new(
            crate::gcp_token::HostSecrets {
                environment: Arc::new(MapEnv(BTreeMap::from([(
                    "SOMEWHERE_CTX_ACME_PROD_TOKEN".into(),
                    "acme-only".into(),
                )]))),
                store: Arc::new(MapStore(BTreeMap::new())),
            },
            BTreeMap::from([
                ("acme".into(), ContextConfig::default()),
                ("acme-prod".into(), ContextConfig::default()),
            ]),
        );
        assert_eq!(
            only_acme_env
                .secret_in_context("acme", "PROD_TOKEN")
                .await
                .unwrap(),
            b"acme-only"
        );
        assert!(
            only_acme_env
                .secret_in_context("acme-prod", "TOKEN")
                .await
                .is_err(),
            "acme-prod + TOKEN must never read acme's SOMEWHERE_CTX_ACME_PROD_TOKEN"
        );

        // (f0) Context-pinned GCP isolation: missing isolated config dir fails closed and ignores
        // ambient GCP_ACCESS_TOKEN; setting gcp_config_dir without gcp_account fails closed;
        // unconfigured named context fails closed with setup hint.
        let gcp_secrets = ContextScopedSecrets::new(
            crate::gcp_token::HostSecrets {
                environment: Arc::new(MapEnv(BTreeMap::from([(
                    "GCP_ACCESS_TOKEN".into(),
                    "ya29.ambient-should-not-leak".into(),
                )]))),
                store: Arc::new(MapStore(BTreeMap::new())),
            },
            BTreeMap::from([
                (
                    "personal".into(),
                    ContextConfig {
                        integrations: Some(sw_config::ContextIntegrationsConfig {
                            gcp_account: Some("ratmreilly@gmail.com".into()),
                            gcp_config_dir: Some("/nonexistent/personal/gcloud".into()),
                            ..sw_config::ContextIntegrationsConfig::default()
                        }),
                        ..ContextConfig::default()
                    },
                ),
                (
                    "dir-only".into(),
                    ContextConfig {
                        integrations: Some(sw_config::ContextIntegrationsConfig {
                            gcp_config_dir: Some("/tmp".into()),
                            ..sw_config::ContextIntegrationsConfig::default()
                        }),
                        ..ContextConfig::default()
                    },
                ),
                ("unconfigured".into(), ContextConfig::default()),
            ]),
        );
        let personal_err = gcp_secrets
            .secret_in_context("personal", "gcloud")
            .await
            .expect_err("pinned personal context must reject ambient token and missing dir");
        assert!(personal_err.to_string().contains("does not exist"));

        let mismatch_err = gcp_secrets
            .secret_in_context("personal", "gcloud:work@example.com")
            .await
            .expect_err("mismatched explicit gcloud account must fail closed");
        assert!(mismatch_err.to_string().contains("does not match context"));

        let dir_only_err = gcp_secrets
            .secret_in_context("dir-only", "gcloud")
            .await
            .expect_err("gcp_config_dir without gcp_account must fail closed");
        assert!(
            dir_only_err
                .to_string()
                .contains("without integrations.gcp_account")
        );

        let unconf_err = gcp_secrets
            .secret_in_context("unconfigured", "gcloud")
            .await
            .expect_err("unconfigured named context must fail closed on gcloud");
        assert!(
            unconf_err
                .to_string()
                .contains("sw provider setup gcp --context unconfigured")
        );

        // (f) Injective store path: slash-separated `{ns}/{account}/{field}` only.
        assert_eq!(
            secrets
                .secret_in_context("acme", "prod-gh/token")
                .await
                .unwrap(),
            b"acme-store-secret"
        );
        assert_eq!(
            secrets
                .secret_in_context("acme-prod", "gh/token")
                .await
                .unwrap(),
            b"acme-prod-store-secret"
        );

        // (g) Unprefixed `{NS}_{NAME}` fallback MUST NOT exist: context `github` asking for
        // `TOKEN` must NEVER read host `GITHUB_TOKEN`!
        assert!(
            secrets.secret_in_context("github", "TOKEN").await.is_err(),
            "context `github` asking for TOKEN must never read host GITHUB_TOKEN"
        );
    }

    #[test]
    fn broker_context_gate_preserves_same_principal_destination_across_multiple_contexts() {
        let gate = BrokerContextGate::default();
        let personal: ContextId = "personal".parse().expect("personal");
        let acme: ContextId = "acme".parse().expect("acme");
        gate.replace_grants_from_rows(&[
            (
                personal.clone(),
                json!({
                    "kind": "grant",
                    "state": "active",
                    "context": "personal",
                    "principal": "bundle:demo@sha256:abc",
                    "destination": "github.com",
                }),
            ),
            (
                acme.clone(),
                json!({
                    "kind": "grant",
                    "state": "active",
                    "context": "acme",
                    "principal": "bundle:demo@sha256:abc",
                    "destination": "github.com",
                }),
            ),
        ]);
        let guard = gate
            .grant_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(guard.contains(&(
            personal,
            "bundle:demo@sha256:abc".into(),
            "github.com".into()
        )));
        assert!(guard.contains(&(acme, "bundle:demo@sha256:abc".into(), "github.com".into())));
    }

    #[test]
    fn validate_provider_ownership_rejects_cross_context_overlap_and_allows_disjoint() {
        let mut disjoint = BTreeMap::new();
        disjoint.insert(
            "personal".into(),
            ContextConfig {
                providers: vec!["gcp-personal".into(), "gcp-personal".into()],
                ..ContextConfig::default()
            },
        );
        disjoint.insert(
            "work".into(),
            ContextConfig {
                providers: vec!["gcp-work".into()],
                ..ContextConfig::default()
            },
        );
        validate_provider_ownership(&disjoint).expect("disjoint ownership must pass");
        assert_eq!(
            context_for_provider(&disjoint, "gcp-personal")
                .as_ref()
                .map(ContextId::as_str),
            Some("personal")
        );
        assert_eq!(context_for_provider(&disjoint, "unowned"), None);

        let mut overlap = disjoint;
        overlap
            .get_mut("work")
            .expect("work")
            .providers
            .push("gcp-personal".into());
        let err = validate_provider_ownership(&overlap).expect_err("overlap must fail closed");
        match err {
            SwdError::Config { reason, message } => {
                assert_eq!(reason, "SW_CONFIG_VALIDATION_FAILED");
                assert!(message.contains("gcp-personal"), "{message}");
                assert!(message.contains("personal"), "{message}");
                assert!(message.contains("work"), "{message}");
            }
            other => panic!("expected SwdError::Config, got {other:?}"),
        }
    }

    #[test]
    fn bundle_principal_context_extracts_ctx_with_or_without_auth() {
        assert_eq!(
            bundle_principal_context("bundle:sw-kind-gcp@abcd#ctx:personal")
                .as_ref()
                .map(ContextId::as_str),
            Some("personal")
        );
        assert_eq!(
            bundle_principal_context("bundle:sw-kind-gcp@abcd#ctx:work#auth:aaaa1111bbbb2222")
                .as_ref()
                .map(ContextId::as_str),
            Some("work")
        );
        assert_eq!(bundle_principal_context("bundle:sw-kind-gcp@abcd"), None);
        assert_eq!(bundle_principal_context("machine:docker/box"), None);
    }

    #[test]
    fn allow_scoped_bundle_principals_fails_closed_when_missing() {
        let mut empty = Composer::new();
        let err = allow_scoped_bundle_principals(&mut empty)
            .expect_err("missing access capabilities must fail closed");
        assert!(
            err.to_string().contains(sw_names::ACCESS_GRANT_V1),
            "unexpected error: {err}"
        );
    }
}
