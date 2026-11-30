//! Context isolation policies for brokered access (Stage 4 Contract #3).
//!
//! Binds contexts (`ContextPolicy`) and machines/principals to those contexts on [`crate::Access`],
//! refusing cross-context destination grants and broker requests with
//! `SW_CONTEXT_BOUNDARY_VIOLATION`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sw_kernel_types::ContextId;

use crate::destination::{Destination, Destinations};

fn default_isolate() -> bool {
    true
}

/// Access policy for one named workspace context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPolicy {
    pub name: String,
    #[serde(default)]
    pub destinations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts_namespace: Option<String>,
    #[serde(default = "default_isolate")]
    pub isolate: bool,
}

impl ContextPolicy {
    /// Builds an isolated context policy with the given name and allowed destinations.
    pub fn new(
        name: impl Into<String>,
        destinations: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            name: name.into(),
            destinations: destinations.into_iter().map(Into::into).collect(),
            accounts_namespace: None,
            isolate: true,
        }
    }

    /// Sets the accounts/secrets namespace for this context.
    #[must_use]
    pub fn with_accounts_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.accounts_namespace = Some(namespace.into());
        self
    }

    /// Configures whether destinations in this context are isolated from other contexts.
    #[must_use]
    pub fn with_isolate(mut self, isolate: bool) -> Self {
        self.isolate = isolate;
        self
    }

    /// Reports whether `destination` is in this context's allowlist.
    pub fn allows(&self, destination: &str) -> bool {
        self.destinations.iter().any(|d| d == destination)
    }
}

/// Checks whether `principal` (optionally bound to `bound_context`) may access `destination`
/// under `contexts`. Two isolated contexts may both include the same destination name (for
/// example `github.com`) because grants, secrets, and optional per-context destination
/// definitions are scoped by `(ContextId, destination)`. When no contexts are registered and
/// `bound_context` is `None`, all destinations are allowed so un-contexted setups keep working
/// unchanged.
pub(crate) fn check_context_access(
    contexts: &BTreeMap<String, ContextPolicy>,
    bound_context: Option<&str>,
    principal: &str,
    destination: &str,
) -> Result<(), String> {
    match bound_context {
        Some(ctx_name) => {
            if let Some(policy) = contexts.get(ctx_name) {
                if policy.allows(destination) {
                    return Ok(());
                }
                if let Some((owner_name, _)) = contexts.iter().find(|(other_name, other_policy)| {
                    other_name.as_str() != ctx_name
                        && other_policy.isolate
                        && other_policy.allows(destination)
                }) {
                    return Err(format!(
                        "context {ctx_name:?} principal {principal} cannot access destination {destination:?} owned by isolated context {owner_name:?}"
                    ));
                }
                return Err(format!(
                    "context {ctx_name:?} principal {principal} cannot access destination {destination:?}: outside context allowlist"
                ));
            }
            if contexts.is_empty() {
                return Ok(());
            }
            if let Some((owner_name, _)) = contexts.iter().find(|(other_name, other_policy)| {
                other_name.as_str() != ctx_name
                    && other_policy.isolate
                    && other_policy.allows(destination)
            }) {
                return Err(format!(
                    "context {ctx_name:?} principal {principal} cannot access destination {destination:?} owned by isolated context {owner_name:?}"
                ));
            }
            Err(format!(
                "context {ctx_name:?} principal {principal} cannot access destination {destination:?}: context policy is not registered"
            ))
        }
        None => {
            if let Some((owner_name, _)) = contexts
                .iter()
                .find(|(_, policy)| policy.isolate && policy.allows(destination))
            {
                return Err(format!(
                    "unbound principal {principal} cannot access destination {destination:?} owned by isolated context {owner_name:?}"
                ));
            }
            Ok(())
        }
    }
}

/// Resolves the effective `ContextId` for an Operation given `call_context`, an optional
/// explicit `context` argument override (permitted only when it matches `call_context` or for a
/// non-delegated daemon-admin call in the default context), and any context the target principal
/// or machine is already bound to.
pub(crate) fn resolve_effective_context(
    call_context: &ContextId,
    explicit_context: Option<&str>,
    is_delegated: bool,
    bound_context: Option<&str>,
    subject: &str,
) -> Result<ContextId, String> {
    let op_context = match explicit_context {
        Some(raw) => {
            let parsed =
                ContextId::new(raw).map_err(|e| format!("invalid context {raw:?}: {e}"))?;
            if parsed != *call_context && !(call_context.is_default() && !is_delegated) {
                return Err(format!(
                    "context override {parsed:?} does not match operation context {:?}",
                    call_context.as_str()
                ));
            }
            parsed
        }
        None => call_context.clone(),
    };
    if let Some(bound) = bound_context {
        if !op_context.is_default() && op_context.as_str() != bound {
            return Err(format!(
                "operation in context {:?} cannot act on {subject} bound to context {bound:?}",
                op_context.as_str()
            ));
        }
        if op_context.is_default() && explicit_context.is_none() {
            return ContextId::new(bound)
                .map_err(|e| format!("invalid bound context {bound:?} for {subject}: {e}"));
        }
    }
    Ok(op_context)
}

/// Returns the in-memory secret cache key for `(context, principal, destination)`.
pub(crate) fn secret_key_in_context(
    context: &ContextId,
    principal: &str,
    destination: &str,
) -> String {
    if principal.starts_with("bundle:") {
        return context.scoped(&format!("{principal}/{destination}"));
    }
    context.scoped(destination)
}

/// In-memory context policies, `(ContextId, destination)` bindings, and machine/principal
/// bindings held inside [`crate::Access`].
#[derive(Debug, Default)]
pub(crate) struct ContextBindings {
    pub(crate) contexts: BTreeMap<String, ContextPolicy>,
    pub(crate) principal_contexts: BTreeMap<String, String>,
    pub(crate) machine_contexts: BTreeMap<String, String>,
    pub(crate) context_destinations: BTreeMap<(ContextId, String), Destination>,
}

impl ContextBindings {
    pub(crate) fn bind_context(&mut self, policy: ContextPolicy) {
        self.contexts.insert(policy.name.clone(), policy);
    }

    pub(crate) fn bind_context_destination(
        &mut self,
        context: &ContextId,
        destination: Destination,
    ) {
        self.context_destinations
            .insert((context.clone(), destination.name.clone()), destination);
    }

    pub(crate) fn bind_context_destinations(
        &mut self,
        context: &ContextId,
        destinations: Destinations,
    ) {
        for name in destinations.names().map(str::to_owned).collect::<Vec<_>>() {
            if let Some(dest) = destinations.get(&name).cloned() {
                self.bind_context_destination(context, dest);
            }
        }
    }

    pub(crate) fn destination_for(&self, context: &ContextId, name: &str) -> Option<&Destination> {
        self.context_destinations
            .get(&(context.clone(), name.to_owned()))
    }

    pub(crate) fn destination_bound_in_other_context(
        &self,
        context: &ContextId,
        name: &str,
    ) -> Option<&ContextId> {
        self.context_destinations
            .keys()
            .find(|(ctx, dest)| ctx != context && dest == name)
            .map(|(ctx, _)| ctx)
    }

    pub(crate) fn bind_machine(&mut self, machine: &str, context: &str) {
        if machine.starts_with("machine:") || machine.starts_with("bundle:") {
            self.principal_contexts
                .insert(machine.to_owned(), context.to_owned());
            if let Some(rest) = machine.strip_prefix("machine:") {
                self.machine_contexts
                    .insert(rest.to_owned(), context.to_owned());
            }
        } else {
            self.machine_contexts
                .insert(machine.to_owned(), context.to_owned());
            self.principal_contexts
                .insert(format!("machine:{machine}"), context.to_owned());
        }
    }

    pub(crate) fn context_of(&self, principal: &str) -> Option<&str> {
        if let Some(ctx) = self.principal_contexts.get(principal) {
            return Some(ctx.as_str());
        }
        if let Some(rest) = principal.strip_prefix("machine:")
            && let Some(ctx) = self.machine_contexts.get(rest)
        {
            return Some(ctx.as_str());
        }
        self.machine_contexts.get(principal).map(String::as_str)
    }

    pub(crate) fn check_principal(&self, principal: &str, destination: &str) -> Result<(), String> {
        check_context_access(
            &self.contexts,
            self.context_of(principal),
            principal,
            destination,
        )
    }

    pub(crate) fn check_principal_in_context(
        &self,
        context: &ContextId,
        principal: &str,
        destination: &str,
    ) -> Result<(), String> {
        if let Some(bound) = self.context_of(principal)
            && !context.is_default()
            && bound != context.as_str()
        {
            return Err(format!(
                "context {:?} request for {principal} conflicts with bound context {bound:?}",
                context.as_str()
            ));
        }
        let effective = if !context.is_default() {
            Some(context.as_str())
        } else {
            self.context_of(principal)
        };
        check_context_access(&self.contexts, effective, principal, destination)
    }

    pub(crate) fn check_machine(
        &self,
        machines: &BTreeMap<String, String>,
        machine: &str,
        destination: &str,
    ) -> Result<(), String> {
        let resolved = resolve_machine(machines, machine).map(|(principal, _)| principal);
        let principal = resolved.as_deref().unwrap_or(machine);
        let bound = self
            .context_of(principal)
            .or_else(|| self.machine_contexts.get(machine).map(String::as_str));
        check_context_access(&self.contexts, bound, principal, destination)
    }

    pub(crate) fn resolve_machine_context(
        &self,
        machines: &BTreeMap<String, String>,
        call_context: &ContextId,
        explicit_context: Option<&str>,
        is_delegated: bool,
        machine: &str,
        destination: &str,
    ) -> Result<ContextId, String> {
        let resolved = resolve_machine(machines, machine).map(|(principal, _)| principal);
        let principal = resolved.as_deref().unwrap_or(machine);
        let bound = self
            .context_of(principal)
            .or_else(|| self.machine_contexts.get(machine).map(String::as_str));
        let effective = resolve_effective_context(
            call_context,
            explicit_context,
            is_delegated,
            bound,
            principal,
        )?;
        self.check_principal_in_context(&effective, principal, destination)?;
        Ok(effective)
    }

    pub(crate) fn resolve_principal_context(
        &self,
        call_context: &ContextId,
        explicit_context: Option<&str>,
        is_delegated: bool,
        principal: &str,
        destination: &str,
    ) -> Result<ContextId, String> {
        let bound = self.context_of(principal);
        let effective = resolve_effective_context(
            call_context,
            explicit_context,
            is_delegated,
            bound,
            principal,
        )?;
        self.check_principal_in_context(&effective, principal, destination)?;
        Ok(effective)
    }

    pub(crate) fn secret_key(&self, principal: &str, destination: &str) -> String {
        let context = self
            .context_of(principal)
            .and_then(|c| ContextId::new(c).ok())
            .unwrap_or_default();
        secret_key_in_context(&context, principal, destination)
    }
}

pub(crate) fn resolve_machine(
    machines: &BTreeMap<String, String>,
    machine: &str,
) -> Option<(String, String)> {
    let named = format!("machine:{machine}");
    if let Some(channel) = machines.get(&named) {
        return Some((named, channel.clone()));
    }
    let mut found = machines.iter().filter(|(principal, _)| {
        principal
            .rsplit('/')
            .next()
            .is_some_and(|bare| bare == machine && !machine.contains('/'))
    });
    match (found.next(), found.next()) {
        (Some((principal, channel)), None) => Some((principal.clone(), channel.clone())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use jiff::Timestamp;
    use serde_json::json;
    use sw_compute::{ProcessError, SecretReader};
    use sw_core::{Composer, Composition};
    use sw_kernel_types::{CapabilityName, Effect, EffectFuture, OperationId};
    use sw_verb::snapshot::DirectCall;

    use super::*;
    use crate::{
        Access, Answer, Ask, Credential, Destination, Destinations, GrantRow,
        SW_CONTEXT_BOUNDARY_VIOLATION, Settings, register,
    };

    #[derive(Debug)]
    struct TestSecrets;

    impl SecretReader for TestSecrets {
        fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
            let answer = match name {
                "GITHUB_TOKEN" => Ok(b"ghp_personal_secret".to_vec()),
                "GITLAB_TOKEN" => Ok(b"glpat_acme_secret".to_vec()),
                "PROGET_KEY" => Ok(b"proget_acme_secret".to_vec()),
                other => Err(ProcessError::Spawn {
                    program: other.to_owned(),
                    message: "missing secret".into(),
                }),
            };
            Box::pin(async move { answer })
        }
    }

    fn side_by_side_access() -> (Arc<Access>, Composition) {
        let destinations = Destinations::new(vec![
            Destination {
                name: "github".into(),
                base: "https://api.github.com".into(),
                account: "GITHUB_TOKEN".into(),
                credential: Credential::Bearer,
                methods: vec!["GET".into()],
                paths: vec!["/".into()],
            },
            Destination {
                name: "gitlab".into(),
                base: "https://gitlab.example.com".into(),
                account: "GITLAB_TOKEN".into(),
                credential: Credential::Header("PRIVATE-TOKEN".into()),
                methods: vec!["GET".into()],
                paths: vec!["/api/v4/".into()],
            },
            Destination {
                name: "proget".into(),
                base: "https://proget.example.com".into(),
                account: "PROGET_KEY".into(),
                credential: Credential::Header("X-ApiKey".into()),
                methods: vec!["GET".into()],
                paths: vec!["/".into()],
            },
        ])
        .expect("destinations");
        let access = Arc::new(Access::new(
            destinations,
            Arc::new(TestSecrets),
            Arc::new(|| Timestamp::UNIX_EPOCH),
        ));
        access.bind_context(
            ContextPolicy::new("personal", ["github"]).with_accounts_namespace("personal"),
        );
        access.bind_context(
            ContextPolicy::new("acme", ["gitlab", "proget"]).with_accounts_namespace("acme"),
        );
        access.machines(BTreeMap::from([
            ("machine:docker/personal-vm".into(), "/ch/p1".into()),
            ("machine:docker/acme-vm".into(), "/ch/v1".into()),
        ]));
        access.bind_machine_context("docker/personal-vm", "personal");
        access.bind_machine_context("docker/acme-vm", "acme");
        access.opened("machine:docker/personal-vm", "e-p1");
        access.opened("machine:docker/acme-vm", "e-v1");
        access.load(&[]);

        let mut composer = Composer::new();
        register(&mut composer, Settings { follow: false }, access.clone()).expect("register");
        let composition = composer.compose(1).expect("compose");
        (access, composition)
    }

    async fn call_grant(
        composition: &Composition,
        machine: &str,
        destination: &str,
    ) -> Result<sw_kernel_types::Receipt, sw_kernel_types::EffectError> {
        let decl = composition
            .registry
            .get(&CapabilityName::new("access.grant.v1").expect("cap"))
            .expect("grant decl");
        let Effect::IdempotentWrite(handler) = &decl.effect else {
            panic!("grant must be idempotent write");
        };
        let op = OperationId::from_parts(Timestamp::UNIX_EPOCH, 99);
        let direct = DirectCall::new(
            decl,
            op,
            json!({"machine": machine, "destination": destination}),
        )
        .expect("direct call");
        handler.execute(direct.call()).await
    }

    #[tokio::test]
    async fn side_by_side_contexts_isolate_grant_and_decide() {
        let (access, composition) = side_by_side_access();

        // Allowed grants succeed in each context.
        assert!(
            call_grant(&composition, "docker/personal-vm", "github")
                .await
                .is_ok()
        );
        assert!(
            call_grant(&composition, "docker/acme-vm", "gitlab")
                .await
                .is_ok()
        );
        assert!(
            call_grant(&composition, "docker/acme-vm", "proget")
                .await
                .is_ok()
        );

        // Cross-context grants are refused with SW_CONTEXT_BOUNDARY_VIOLATION.
        for (machine, forbidden) in [
            ("docker/personal-vm", "gitlab"),
            ("docker/personal-vm", "proget"),
            ("docker/personal-vm", "other"),
            ("docker/acme-vm", "github"),
        ] {
            let err = call_grant(&composition, machine, forbidden)
                .await
                .expect_err("cross-context grant must be refused");
            assert_eq!(
                err.reason, SW_CONTEXT_BOUNDARY_VIOLATION,
                "{machine} -> {forbidden}: {err:?}"
            );
            assert!(!err.retryable);
        }

        // Allowed decide calls succeed.
        assert!(matches!(
            access
                .decide(&Ask {
                    principal: "machine:docker/personal-vm".into(),
                    epoch: "e-p1".into(),
                    destination: "github".into(),
                    method: "GET".into(),
                    path: "/user".into(),
                })
                .await,
            Answer::Allow { .. }
        ));
        assert!(matches!(
            access
                .decide(&Ask {
                    principal: "machine:docker/acme-vm".into(),
                    epoch: "e-v1".into(),
                    destination: "gitlab".into(),
                    method: "GET".into(),
                    path: "/api/v4/projects".into(),
                })
                .await,
            Answer::Allow { .. }
        ));

        // Even if a stale or planted grant row existed, decide refuses cross-context requests.
        access.apply(GrantRow {
            key: GrantRow::key_of("machine:docker/personal-vm", "gitlab"),
            kind: "grant".into(),
            principal: "machine:docker/personal-vm".into(),
            destination: "gitlab".into(),
            state: "active".into(),
            methods: vec!["GET".into()],
            paths: vec!["/api/v4/".into()],
            channel: Some("/ch/p1".into()),
            operation: "op_stale".into(),
            at: Timestamp::UNIX_EPOCH,
        });
        for (principal, epoch, forbidden, path) in [
            (
                "machine:docker/personal-vm",
                "e-p1",
                "gitlab",
                "/api/v4/projects",
            ),
            ("machine:docker/personal-vm", "e-p1", "proget", "/"),
            ("machine:docker/acme-vm", "e-v1", "github", "/user"),
        ] {
            let answer = access
                .decide(&Ask {
                    principal: principal.into(),
                    epoch: epoch.into(),
                    destination: forbidden.into(),
                    method: "GET".into(),
                    path: path.into(),
                })
                .await;
            assert!(
                matches!(&answer, Answer::Refuse { reason, .. } if *reason == SW_CONTEXT_BOUNDARY_VIOLATION),
                "{principal} -> {forbidden}: {answer:?}"
            );
        }
    }
}
