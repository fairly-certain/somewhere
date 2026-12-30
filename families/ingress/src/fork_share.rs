//! Fork-to-share composite workflow (`ingress.fork-share.v1`):
//! forks a running machine into an isolated copy with its own identity, revokes internal
//! brokered `access` destinations on the copy, refreshes local routes, and exposes the copy
//! via `ingress.share.v1` without exposing or mutating the developer's active working machine.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{
    CapabilityName, ChildOutcome, ChildSpec, Dispatched, EffectCall, IntentKey, Planned, Reverse,
    TerminalKind, Undone,
};
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::failure::{IngressError, VerbError};
use crate::share_verbs::{
    DEFAULT_SHARE_PROVIDER, DEFAULT_SHARE_TTL_SECONDS, MAX_SHARE_TTL_SECONDS, MIN_SHARE_TTL_SECONDS,
};
use crate::types::{ActiveShare, ShareScope};

fn default_ttl() -> u64 {
    DEFAULT_SHARE_TTL_SECONDS
}

fn default_provider() -> String {
    DEFAULT_SHARE_PROVIDER.to_owned()
}

fn default_block_dev_paths() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ForkShareArguments {
    /// Source running machine name to fork.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    /// Name of the isolated forked copy to create and share (must differ from `machine`).
    #[schemars(length(min = 1))]
    pub(crate) copy: String,
    /// Optional provider instance override passed to `machine.fork.v1`.
    #[serde(default)]
    pub(crate) instance: Option<String>,
    /// Optional declared service name from `~/.config/somewhere/routes`.
    #[serde(default)]
    pub(crate) service: Option<String>,
    /// Optional explicit guest port (1024..=65535); defaults to the service's declared port.
    #[serde(default)]
    pub(crate) port: Option<u16>,
    /// Ingress provider kind (default `"tailscale-serve"`).
    #[serde(default = "default_provider")]
    pub(crate) provider: String,
    /// Audience scope (`"tailnet"` or `"public"`, default `"tailnet"`).
    #[serde(default)]
    #[schemars(schema_with = "crate::types::share_scope_schema")]
    pub(crate) scope: ShareScope,
    /// Share lifetime in seconds (60..=86400, default 3600).
    #[serde(default = "default_ttl")]
    pub(crate) ttl_seconds: u64,
    /// Block dev-introspection paths (`/.env`, `/.git`, `/@vite`, `/actuator`, etc.); default true.
    #[serde(default = "default_block_dev_paths")]
    pub(crate) block_dev_paths: bool,
    /// Internal `access` destinations to revoke on the forked copy before sharing (e.g. `["gitlab"]`).
    #[serde(default)]
    pub(crate) revoke_destinations: Vec<String>,
    /// Keep the temporary checkpoint created by `machine.fork.v1` (default false).
    #[serde(default)]
    pub(crate) keep_checkpoint: bool,
}

impl ForkShareArguments {
    fn normalized_destinations(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for raw in &self.revoke_destinations {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
                out.push(trimmed.to_owned());
            }
        }
        out
    }

    fn validate(&self) -> Result<(), IngressError> {
        let machine = self.machine.trim();
        let copy = self.copy.trim();
        if machine.is_empty() || copy.is_empty() || machine == copy {
            return Err(IngressError::Failed(format!(
                "fork-share copy {copy:?} must be a non-empty name distinct from source machine {machine:?}"
            )));
        }
        if let Some(port) = self.port
            && port < 1024
        {
            return Err(IngressError::PortInvalid(port));
        }
        if !(MIN_SHARE_TTL_SECONDS..=MAX_SHARE_TTL_SECONDS).contains(&self.ttl_seconds) {
            return Err(IngressError::TtlInvalid(self.ttl_seconds));
        }
        let provider = {
            let p = self.provider.trim();
            if p.is_empty() {
                DEFAULT_SHARE_PROVIDER
            } else {
                p
            }
        };
        if provider == "tailscale-serve" && self.scope == ShareScope::Public {
            return Err(IngressError::ProviderUnavailable(
                "tailscale-serve supports only scope \"tailnet\"; refusing before forking".into(),
            ));
        }
        if provider == "cloudflare-tunnel" && self.scope == ShareScope::Tailnet {
            return Err(IngressError::ProviderUnavailable(
                "cloudflare-tunnel supports only scope \"public\"; refusing before forking".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ForkShared {
    #[schemars(schema_with = "string")]
    pub(crate) source_machine: String,
    #[schemars(schema_with = "string")]
    pub(crate) copy: String,
    #[schemars(schema_with = "array")]
    pub(crate) revoked_destinations: Vec<String>,
    #[schemars(schema_with = "object")]
    pub(crate) share: ActiveShare,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActiveShare>,
}

fn child(key: &str, capability: &str, arguments: Value) -> Option<ChildSpec> {
    Some(ChildSpec {
        key: Some(IntentKey::new(key).ok()?),
        capability: CapabilityName::new(capability).ok()?,
        arguments,
        background: false,
        after: Vec::new(),
        authority: None,
    })
}

fn succeeded<'a>(dispatched: &'a [Dispatched], key: &str) -> Option<&'a Dispatched> {
    dispatched
        .iter()
        .find(|d| d.key.as_str() == key && d.settled == Some(TerminalKind::Succeeded))
}

fn revoke_key(dest: &str) -> String {
    let sanitized: String = dest
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("revoke-{sanitized}")
}

/// Deterministic composite plan for `ingress.fork-share.v1`:
/// 1. `machine.fork.v1` -> creates isolated `copy` from `machine`
/// 2. `access.revoke.v1` -> revokes each destination in `revoke_destinations` on `copy`
/// 3. `ingress.observe.v1` (`reread: true`) -> discovers `copy`'s routes
/// 4. `ingress.share.v1` -> exposes `copy` over the requested ingress provider
pub(crate) fn plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<ForkShareArguments>(arguments.clone()) else {
        return Planned::default();
    };
    if args.validate().is_err() {
        return Planned::default();
    }
    let machine = args.machine.trim();
    let copy = args.copy.trim();
    let instance = args
        .instance
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut children = Vec::new();
    let mut fork_args = Map::new();
    fork_args.insert("machine".into(), json!(machine));
    fork_args.insert("copies".into(), json!([copy]));
    fork_args.insert("keep".into(), json!(args.keep_checkpoint));
    if let Some(inst) = instance {
        fork_args.insert("instance".into(), json!(inst));
    }
    children.push(child(
        "fork",
        sw_names::MACHINE_FORK_V1,
        Value::Object(fork_args),
    ));
    if succeeded(dispatched, "fork").is_none() {
        return children.into_iter().flatten().collect::<Vec<_>>().into();
    }

    let destinations = args.normalized_destinations();
    let copy_target = match instance {
        Some(inst) => format!("{inst}/{copy}"),
        None => copy.to_owned(),
    };
    let mut all_revoked = true;
    for dest in &destinations {
        let key = revoke_key(dest);
        children.push(child(
            &key,
            sw_names::ACCESS_REVOKE_V1,
            json!({
                "machine": copy_target,
                "destination": dest,
            }),
        ));
        if succeeded(dispatched, &key).is_none() {
            all_revoked = false;
        }
    }
    if !all_revoked {
        return children.into_iter().flatten().collect::<Vec<_>>().into();
    }

    children.push(child("observe", crate::OBSERVE, json!({"reread": true})));
    if succeeded(dispatched, "observe").is_none() {
        return children.into_iter().flatten().collect::<Vec<_>>().into();
    }

    let provider = {
        let p = args.provider.trim();
        if p.is_empty() {
            DEFAULT_SHARE_PROVIDER
        } else {
            p
        }
    };
    let mut share_args = Map::new();
    share_args.insert("machine".into(), json!(copy));
    if let Some(svc) = args
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        share_args.insert("service".into(), json!(svc));
    }
    if let Some(port) = args.port {
        share_args.insert("port".into(), json!(port));
    }
    share_args.insert("provider".into(), json!(provider));
    share_args.insert("scope".into(), json!(args.scope));
    share_args.insert("ttl_seconds".into(), json!(args.ttl_seconds));
    share_args.insert("block_dev_paths".into(), json!(args.block_dev_paths));
    children.push(child("share", crate::SHARE, Value::Object(share_args)));

    children.into_iter().flatten().collect::<Vec<_>>().into()
}

fn find_outcome<'a>(children: &'a [ChildOutcome], key: &str) -> Option<&'a ChildOutcome> {
    children.iter().find(|c| c.key.as_str() == key)
}

/// `ingress.fork-share.v1`.
pub(crate) struct ForkShare;

impl Verb for ForkShare {
    const NAME: &'static str = "ingress.fork-share.v1";
    type Input = ForkShareArguments;
    type Output = ForkShared;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Fork a running machine into an isolated copy, revoke listed internal access grants on the copy, and share the copy over a time-bounded HTTPS ingress share.",
            "Never directly: invoked by sw ingress share --fork (person-only; agents are denied by default policy and should request a scoped ingress.grant.v1 instead).",
        )
        .avoid_when("Quick personal preview on your own Tailnet where sharing the existing machine with ingress.share.v1 is sufficient.")
        .example(json!({
            "machine": "int-9709",
            "copy": "int-9709-share",
            "service": "frontend",
            "provider": "tailscale-serve",
            "scope": "tailnet",
            "ttl_seconds": 3600,
            "block_dev_paths": true,
            "revoke_destinations": ["gitlab"]
        }))
        .arguments(&[
            ("machine", "Source running machine name to fork."),
            ("copy", "Name of the isolated forked copy to create and share (must differ from machine)."),
            ("instance", "Optional provider instance override for machine.fork.v1."),
            ("service", "Optional declared service name from ~/.config/somewhere/routes."),
            ("port", "Optional explicit guest port (1024..=65535)."),
            ("provider", "Ingress provider kind (default tailscale-serve)."),
            ("scope", "Audience scope: tailnet (default) or public."),
            ("ttl_seconds", "Share lifetime in seconds between 60 and 86400 (default 3600)."),
            ("block_dev_paths", "Block dev-introspection paths (/.env, /.git, /@vite, /actuator) (default true)."),
            ("revoke_destinations", "Internal access destinations to revoke on the forked copy before sharing."),
            ("keep_checkpoint", "Keep the temporary checkpoint created during machine.fork.v1 (default false)."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "share".into()]),
            positional: vec!["machine".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        args.validate()?;
        let source_machine = args.machine.trim().to_owned();
        let copy = args.copy.trim().to_owned();
        let fork = find_outcome(call.children, "fork").ok_or_else(|| {
            IngressError::Failed(format!(
                "fork-share of {source_machine} into {copy} did not run machine.fork.v1"
            ))
        })?;
        if fork.state != TerminalKind::Succeeded {
            return Err(IngressError::Failed(format!(
                "machine.fork.v1 of {source_machine} into {copy} ended {:?}",
                fork.state
            ))
            .into());
        }
        let destinations = args.normalized_destinations();
        for dest in &destinations {
            let key = revoke_key(dest);
            let rev = find_outcome(call.children, &key).ok_or_else(|| {
                IngressError::Failed(format!(
                    "access.revoke.v1 for destination {dest:?} on {copy} did not run"
                ))
            })?;
            if rev.state != TerminalKind::Succeeded {
                return Err(IngressError::Failed(format!(
                    "access.revoke.v1 for destination {dest:?} on {copy} ended {:?}",
                    rev.state
                ))
                .into());
            }
        }
        let share_child = find_outcome(call.children, "share").ok_or_else(|| {
            IngressError::Failed(format!(
                "ingress.share.v1 on forked copy {copy} did not run"
            ))
        })?;
        if share_child.state != TerminalKind::Succeeded {
            return Err(IngressError::Failed(format!(
                "ingress.share.v1 on forked copy {copy} ended {:?}",
                share_child.state
            ))
            .into());
        }
        let share_val = share_child.output.get("share").cloned().ok_or_else(|| {
            IngressError::Failed("ingress.share.v1 output lacked share payload".into())
        })?;
        let share: ActiveShare = serde_json::from_value(share_val).map_err(|e| {
            IngressError::Failed(format!("decode share output from ingress.share.v1: {e}"))
        })?;
        let rows: Vec<ActiveShare> = share_child
            .output
            .get("rows")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_else(|| vec![share.clone()]);
        let summary = format!(
            "forked {source_machine} -> {copy} (revoked {} access grant(s)) and shared at {} until {}",
            destinations.len(),
            share.url,
            share.expires_at
        );
        let native = json!({
            "source_machine": source_machine,
            "copy": copy,
            "revoked_destinations": destinations,
            "share_id": share.share_id,
            "url": share.url,
            "expires_at": share.expires_at,
        });
        Ok(Ran::new(
            ForkShared {
                source_machine,
                copy,
                revoked_destinations: destinations,
                share,
                rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ForkShareUndoArguments {
    /// Forked copy name to force-delete if it was created.
    #[serde(default)]
    pub(crate) copy: Option<String>,
    /// Optional provider instance override for `machine.delete.v1`.
    #[serde(default)]
    pub(crate) instance: Option<String>,
    /// Share ID to revoke if `ingress.share.v1` succeeded.
    #[serde(default)]
    pub(crate) share_id: Option<String>,
    /// Operation ID being compensated.
    #[schemars(length(min = 1))]
    pub(crate) compensates: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ForkShareUndone {
    #[schemars(schema_with = "string")]
    pub(crate) compensates: String,
    pub(crate) revoked_share: bool,
    pub(crate) deleted_copy: bool,
}

/// Compensation planner for `ingress.fork-share.v1`: revokes the share (if created) and deletes
/// the forked copy (if created) so failed or undone fork-shares never leave orphaned VMs.
pub(crate) fn reverse_fork_share(undone: &Undone<'_>) -> Result<Reverse, String> {
    let args: ForkShareArguments =
        serde_json::from_value(undone.arguments.clone()).map_err(|e| e.to_string())?;
    let forked = undone
        .children
        .iter()
        .any(|c| c.key.as_str() == "fork" && c.state == TerminalKind::Succeeded);
    let share_id = undone
        .children
        .iter()
        .find(|c| c.key.as_str() == "share" && c.state == TerminalKind::Succeeded)
        .and_then(|c| c.output.get("share"))
        .and_then(|s| s.get("share_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    if !forked && share_id.is_none() {
        return Ok(Reverse::NoEffect(format!(
            "fork-share of {} created neither a copy nor a share",
            args.machine
        )));
    }
    let mut out = Map::new();
    out.insert("compensates".into(), json!(undone.operation.to_string()));
    if forked {
        out.insert("copy".into(), json!(args.copy.trim()));
        if let Some(inst) = args
            .instance
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.insert("instance".into(), json!(inst));
        }
    }
    if let Some(id) = share_id {
        out.insert("share_id".into(), json!(id));
    }
    Ok(Reverse::With(Value::Object(out)))
}

pub(crate) fn undo_plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<ForkShareUndoArguments>(arguments.clone()) else {
        return Planned::default();
    };
    let mut children = Vec::new();
    if let Some(share_id) = args
        .share_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        children.push(child(
            "revoke-share",
            crate::REVOKE,
            json!({"share_id": share_id}),
        ));
        if dispatched
            .iter()
            .find(|d| d.key.as_str() == "revoke-share")
            .and_then(|d| d.settled)
            .is_none()
        {
            return children.into_iter().flatten().collect::<Vec<_>>().into();
        }
    }
    if let Some(copy) = args
        .copy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut del = Map::new();
        del.insert("machine".into(), json!(copy));
        del.insert("force".into(), json!(true));
        if let Some(inst) = args
            .instance
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            del.insert("instance".into(), json!(inst));
        }
        children.push(child(
            "delete-copy",
            sw_names::MACHINE_DELETE_V1,
            Value::Object(del),
        ));
    }
    children.into_iter().flatten().collect::<Vec<_>>().into()
}

/// `ingress.fork-share.undo.v1`.
pub(crate) struct ForkShareUndo;

impl Verb for ForkShareUndo {
    const NAME: &'static str = "ingress.fork-share.undo.v1";
    type Input = ForkShareUndoArguments;
    type Output = ForkShareUndone;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Compensate an ingress.fork-share.v1 Operation by revoking its share and force-deleting its forked copy.",
            "Never directly: kernel compensation dispatched automatically when ingress.fork-share.v1 fails or is undone.",
        )
        .example(json!({"copy": "int-9709-share", "share_id": "shr_1", "compensates": "op_1"}))
        .arguments(&[
            ("copy", "Forked copy name to force-delete if created."),
            ("instance", "Optional provider instance override for machine.delete.v1."),
            ("share_id", "Share ID to revoke if created."),
            ("compensates", "Operation ID of the ingress.fork-share.v1 being undone."),
        ])
    }

    async fn run(
        &self,
        args: Self::Input,
        call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let revoked_share = find_outcome(call.children, "revoke-share")
            .is_some_and(|c| c.state == TerminalKind::Succeeded);
        let deleted_copy = find_outcome(call.children, "delete-copy")
            .is_some_and(|c| c.state == TerminalKind::Succeeded);
        let summary = format!(
            "undid fork-share {}: revoked_share={revoked_share}, deleted_copy={deleted_copy}",
            args.compensates
        );
        let native = json!({
            "compensates": args.compensates,
            "revoked_share": revoked_share,
            "deleted_copy": deleted_copy,
        });
        Ok(Ran::new(
            ForkShareUndone {
                compensates: args.compensates,
                revoked_share,
                deleted_copy,
            },
            native,
            summary,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dispatched_ok(key: &str) -> Dispatched {
        Dispatched {
            key: IntentKey::new(key).unwrap(),
            operation: None,
            settled: Some(TerminalKind::Succeeded),
            output: Map::new(),
        }
    }

    #[test]
    fn plan_progresses_fork_revoke_observe_share_in_order() {
        let args = json!({
            "machine": "int-9709",
            "copy": "int-9709-qa",
            "service": "frontend",
            "provider": "dns01-wildcard",
            "scope": "tailnet",
            "ttl_seconds": 1800,
            "revoke_destinations": ["gitlab", "aws", "gitlab"]
        });

        // Stage 1: only fork dispatched initially.
        let p1 = plan(&args, &[]);
        assert_eq!(p1.children.len(), 1);
        assert_eq!(p1.children[0].key.as_ref().unwrap().as_str(), "fork");
        assert_eq!(
            p1.children[0].capability.as_str(),
            sw_names::MACHINE_FORK_V1
        );

        // Stage 2: after fork succeeds, deduplicated access revocations are dispatched.
        let d1 = vec![dispatched_ok("fork")];
        let p2 = plan(&args, &d1);
        assert_eq!(p2.children.len(), 3);
        assert_eq!(
            p2.children[1].key.as_ref().unwrap().as_str(),
            "revoke-gitlab"
        );
        assert_eq!(
            p2.children[1].capability.as_str(),
            sw_names::ACCESS_REVOKE_V1
        );
        assert_eq!(p2.children[2].key.as_ref().unwrap().as_str(), "revoke-aws");

        // Stage 3: after revocations succeed, ingress.observe.v1 (reread=true) runs.
        let d2 = vec![
            dispatched_ok("fork"),
            dispatched_ok("revoke-gitlab"),
            dispatched_ok("revoke-aws"),
        ];
        let p3 = plan(&args, &d2);
        assert_eq!(p3.children.len(), 4);
        assert_eq!(p3.children[3].key.as_ref().unwrap().as_str(), "observe");
        assert_eq!(p3.children[3].capability.as_str(), crate::OBSERVE);
        assert_eq!(p3.children[3].arguments["reread"], json!(true));

        // Stage 4: after observe succeeds, ingress.share.v1 targets the forked copy.
        let d3 = vec![
            dispatched_ok("fork"),
            dispatched_ok("revoke-gitlab"),
            dispatched_ok("revoke-aws"),
            dispatched_ok("observe"),
        ];
        let p4 = plan(&args, &d3);
        assert_eq!(p4.children.len(), 5);
        assert_eq!(p4.children[4].key.as_ref().unwrap().as_str(), "share");
        assert_eq!(p4.children[4].capability.as_str(), crate::SHARE);
        assert_eq!(p4.children[4].arguments["machine"], json!("int-9709-qa"));
        assert_eq!(
            p4.children[4].arguments["provider"],
            json!("dns01-wildcard")
        );
    }

    #[test]
    fn invalid_arguments_plan_no_children() {
        let same_name = json!({"machine": "int-1", "copy": "int-1"});
        assert!(plan(&same_name, &[]).children.is_empty());

        let bad_ttl = json!({"machine": "int-1", "copy": "int-1-qa", "ttl_seconds": 10});
        assert!(plan(&bad_ttl, &[]).children.is_empty());

        let bad_port = json!({"machine": "int-1", "copy": "int-1-qa", "port": 80});
        assert!(plan(&bad_port, &[]).children.is_empty());

        // Provider/scope mismatch fails fast before spawning machine.fork.v1.
        let ts_public = json!({"machine": "int-1", "copy": "int-1-qa", "provider": "tailscale-serve", "scope": "public"});
        assert!(plan(&ts_public, &[]).children.is_empty());

        let cf_tailnet = json!({"machine": "int-1", "copy": "int-1-qa", "provider": "cloudflare-tunnel", "scope": "tailnet"});
        assert!(plan(&cf_tailnet, &[]).children.is_empty());
    }

    #[test]
    fn undo_plan_revokes_share_then_force_deletes_copy() {
        let args = json!({
            "copy": "int-9709-qa",
            "share_id": "shr_1",
            "compensates": "op_1"
        });
        let p1 = undo_plan(&args, &[]);
        assert_eq!(p1.children.len(), 1);
        assert_eq!(p1.children[0].capability.as_str(), crate::REVOKE);

        let p2 = undo_plan(&args, &[dispatched_ok("revoke-share")]);
        assert_eq!(p2.children.len(), 2);
        assert_eq!(
            p2.children[1].capability.as_str(),
            sw_names::MACHINE_DELETE_V1
        );
        assert_eq!(p2.children[1].arguments["force"], json!(true));
    }
}
