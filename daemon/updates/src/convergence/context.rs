//! [`StepContext`]: who a convergence step acts for and where it sits in its run.
//!
//! A step runs inside `host.upgrade.v1`, `bundle.sync.v1` or `fleet.converge.v1`. Every child
//! it submits, here or carried to a peer, is that Operation's child as its caller: the same
//! principal, delegation and Context, with the Operation as parent. The kernel admits a child
//! only under its parent's principal and Context (`sw_kernel` pipeline), and the federation
//! proxy carries only a person or a delegated run (`sw_kernel::proxy::carried`), never a root
//! daemon principal.
//!
//! Its keys are deterministic ([`StepContext::key`]): the same run, wave, target, version and
//! attempt always name the same Intent, so a lost answer, a retry of the same attempt or a
//! wake after a restart reconciles with the Operation already submitted instead of starting a
//! second one beside it.

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sw_core::DaemonSlot;
use sw_kernel::{ContextId, Delegation, EffectCall, OperationId, Principal};

/// Who a convergence step acts for and where it sits in its run.
#[derive(Debug, Clone, PartialEq)]
pub struct StepContext {
    /// The Operation the step runs in, whose children it submits; none for a replay after it
    /// settled (wake on reconnect), whose children are roots.
    pub parent: Option<OperationId>,
    /// The run the step belongs to, which every key names: its first Operation's ID.
    pub run: String,
    /// The caller: the principal of the Operation the step runs in.
    pub principal: Principal,
    /// The caller's delegation, when a delegated run or proxy sent the Operation.
    pub delegation: Option<Delegation>,
    /// The caller's Context.
    pub context: ContextId,
    /// The channel requested for the run; none follows the daemon's configured one.
    pub channel: Option<String>,
    /// The wave the step belongs to (`canary`, `gateways`, ...), or the verb's own name.
    pub wave: String,
    /// The attempt within the step, counted from 0 by the wave engine's backoff.
    pub attempt: u32,
    /// Explicit caller override (`allow_quarantined: true`) permitting a quarantined release.
    pub allow_quarantined: bool,
}

impl StepContext {
    /// A context for an Operation `parent` run by `principal`.
    pub fn new(parent: OperationId, principal: Principal, context: ContextId) -> Self {
        Self {
            parent: Some(parent),
            run: parent.to_string(),
            principal,
            delegation: None,
            context,
            channel: None,
            wave: String::new(),
            attempt: 0,
            allow_quarantined: false,
        }
    }

    /// The context of the Operation `call` runs, as its record names its caller: the
    /// principal, delegation and Context it was submitted with. When the record cannot be
    /// read (the daemon is stopping) it is the daemon's own principal, which the proxy
    /// refuses, so nothing is carried for an unknown caller.
    pub async fn of_call(daemon: &DaemonSlot, call: &EffectCall<'_>) -> Self {
        let id = call.attempt.operation;
        let fallback = || {
            let mut ctx = Self::new(id, Principal::Daemon(call.daemon.id), call.context.clone());
            ctx.delegation = call.delegation.cloned();
            ctx
        };
        let Some(handle) = daemon.get() else {
            return fallback();
        };
        match handle.operation(id).await {
            Ok(Some(read)) => {
                let mut ctx = Self::new(id, read.record.principal, read.record.context);
                ctx.delegation = read.record.delegation;
                ctx
            }
            _ => fallback(),
        }
    }

    /// The context with `channel` requested.
    #[must_use]
    pub fn with_channel(mut self, channel: Option<String>) -> Self {
        self.channel = channel.filter(|c| !c.trim().is_empty());
        self
    }

    /// The context with explicit `allow_quarantined` override.
    #[must_use]
    pub fn with_allow_quarantined(mut self, allow: bool) -> Self {
        self.allow_quarantined = allow;
        self
    }

    /// The context of one step: its wave and attempt.
    #[must_use]
    pub fn step(&self, wave: &str, attempt: u32) -> Self {
        Self {
            wave: wave.to_owned(),
            attempt,
            ..self.clone()
        }
    }

    /// The deterministic Intent key of `verb` on `target` at `version` in this step: a
    /// readable prefix and a digest of `(run, wave, target, version, attempt, verb)`, within
    /// [`sw_kernel::IntentKey::MAX`].
    pub fn key(&self, verb: &str, target: &str, version: &str) -> String {
        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut hash = Sha256::new();
        for part in [
            self.run.as_str(),
            self.wave.as_str(),
            target,
            version,
            &self.attempt.to_string(),
            verb,
        ] {
            hash.update(part.as_bytes());
            hash.update([0u8]);
        }
        let digest: String = hash
            .finalize()
            .iter()
            .take(10)
            .map(|b| format!("{b:02x}"))
            .collect();
        let readable: String = format!("cv-{verb}-{target}")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let tail = format!("-{digest}");
        let room = sw_kernel::IntentKey::MAX.saturating_sub(tail.len());
        let head: String = readable.chars().take(room).collect();
        format!("{head}{tail}")
    }

    /// The members a deferred target keeps to replay this step after a restart, the
    /// caller's delegation among them: a replay is admitted (here, and by the federation
    /// proxy) only while that grant is still in force, and is refused once it expired or was
    /// revoked, never widened to the principal acting alone.
    pub fn persisted(&self) -> Value {
        let mut persisted = serde_json::json!({
            "run": self.run,
            "principal": self.principal.to_string(),
            "context": self.context.as_str(),
            "channel": self.channel,
        });
        if let Some(delegation) = &self.delegation
            && let Ok(d) = serde_json::to_value(delegation)
        {
            persisted["delegation"] = d;
        }
        persisted
    }

    /// Whether the delegation this context acts under has expired at `now`.
    pub fn delegation_expired(&self, now: jiff::Timestamp) -> bool {
        self.delegation.as_ref().is_some_and(|d| d.expires <= now)
    }

    /// The context a persisted step replays in: a root (no parent) under its run's caller.
    /// A delegation that no longer reads is no context at all: the replay is refused rather
    /// than run as the principal without it.
    pub fn replayed(persisted: &Value, wave: &str) -> Option<Self> {
        let text = |k: &str| persisted.get(k).and_then(Value::as_str);
        let principal = text("principal")?.parse::<Principal>().ok()?;
        let context = ContextId::new(text("context")?).ok()?;
        let delegation = match persisted.get("delegation").filter(|d| !d.is_null()) {
            None => None,
            Some(d) => Some(serde_json::from_value::<Delegation>(d.clone()).ok()?),
        };
        Some(Self {
            parent: None,
            run: text("run")?.to_owned(),
            principal,
            delegation,
            context,
            channel: text("channel").map(str::to_owned),
            wave: wave.to_owned(),
            attempt: 0,
            allow_quarantined: false,
        })
    }
}

#[cfg(test)]
pub(crate) fn test_context() -> StepContext {
    StepContext {
        parent: None,
        run: "op_test_run".into(),
        principal: Principal::Person("example@local".into()),
        delegation: None,
        context: ContextId::default(),
        channel: None,
        wave: "canary".into(),
        attempt: 0,
        allow_quarantined: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_deterministic_per_run_wave_target_version_and_attempt() {
        let ctx = test_context();
        let a = ctx.key("host", "studio", "v0.47.0");
        assert_eq!(
            a,
            ctx.key("host", "studio", "v0.47.0"),
            "a retry names it again"
        );
        assert!(a.starts_with("cv-host-studio-"), "{a}");
        assert_ne!(a, ctx.step("canary", 1).key("host", "studio", "v0.47.0"));
        assert_ne!(
            a,
            ctx.step("hosts_bundles", 0)
                .key("host", "studio", "v0.47.0")
        );
        assert_ne!(a, ctx.key("host", "studio", "v0.48.0"));
        let other_run = StepContext {
            run: "op_other".into(),
            ..ctx.clone()
        };
        assert_ne!(a, other_run.key("host", "studio", "v0.47.0"));
        let long = ctx.key("host", &"x/".repeat(200), "v0.47.0");
        assert!(long.chars().count() <= sw_kernel::IntentKey::MAX, "{long}");
        assert!(sw_kernel::IntentKey::new(long).is_ok());
    }

    #[test]
    fn a_persisted_step_replays_as_a_root_under_its_callers_principal() {
        let ctx = test_context().with_channel(Some("beta".into()));
        let back = StepContext::replayed(&ctx.persisted(), "sandboxes").expect("replays");
        assert_eq!(back.parent, None);
        assert_eq!(back.run, ctx.run);
        assert_eq!(back.principal, ctx.principal);
        assert_eq!(back.channel.as_deref(), Some("beta"));
        assert_eq!(back.wave, "sandboxes");
        assert!(StepContext::replayed(&serde_json::json!({}), "x").is_none());
    }

    #[test]
    fn a_persisted_step_keeps_its_callers_delegation_and_knows_when_it_ends() {
        let at = |s: &str| s.parse::<jiff::Timestamp>().unwrap();
        let mut ctx = test_context();
        ctx.principal = Principal::Agent {
            harness: "claude".into(),
            run: "run-1".into(),
        };
        ctx.delegation = Some(Delegation {
            for_person: Principal::Person("example@local".into()),
            ceiling: "converge".into(),
            expires: at("2026-12-10T10:00:00Z"),
            granted_by: sw_kernel::DecisionId::from_parts(at("2026-12-10T09:00:00Z"), 7),
            proxy: None,
            compute_allowance: None,
        });
        let back = StepContext::replayed(&ctx.persisted(), "hosts_bundles").expect("replays");
        assert_eq!(back.principal, ctx.principal);
        assert_eq!(
            back.delegation, ctx.delegation,
            "the grant travels with the replay"
        );
        assert!(!back.delegation_expired(at("2026-12-10T09:30:00Z")));
        assert!(back.delegation_expired(at("2026-12-10T10:00:00Z")));

        let mut broken = ctx.persisted();
        broken["delegation"] = serde_json::json!({"kind": "nonsense"});
        assert!(
            StepContext::replayed(&broken, "x").is_none(),
            "an unreadable grant never replays as the bare principal"
        );
    }
}
