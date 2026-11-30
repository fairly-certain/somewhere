//! S16's vocabulary (O4): each daemon's provider class, the faults that reach the recovery
//! budget and an unproven absence, a person's resolution of an owner, and the expectations
//! about owners, dispositions and the truth ledger.
//!
//! - `provider_class: authoritative` declares the daemon's fake authoritative over its own
//!   chain; `evidence_only` declares it evidence only and makes it answer lookups from its
//!   listing alone, so an absence it reports names no revision.
//! - `runtime_unreachable: {daemon, for}` loses the answer of every write asked meanwhile
//!   and fails every lookup for the span, as a runtime daemon restarting does.
//! - `empty_listing_before_commit: {key, kill_after: effect_begun, commits_after}` delays
//!   the commit of the next write the daemon is asked for and kills the daemon once the
//!   step's action has dispatched it, with the request at the provider and not yet
//!   committed, then restarts it, so its lookup reads a listing that does not show the
//!   request yet. A kill at the `effect_begun` boundary itself would fall before dispatch,
//!   where nothing reached the provider, so the world kills the process after it.
//! - `lose_receipt: {key}` loses the answer of the keyed Operation's next run.
//! - `resolve: {resource, action, evidence, author, operation}` delivers `kernel.resource.resolve.v1`
//!   to the resource's owner as the author.

use serde::Deserialize;
use serde_json::Value;
use sw_kernel::{
    Body, DispositionKind, EntryKind, OWN, Operation, OperationIntent, Principal, ProviderClass,
    Resolution,
};
use sw_provider_fake::{Fake, Lookups};

use crate::load::Span;
use crate::world::{World, WorldError, action};

/// A daemon's provider class, as the setup names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassSpec {
    Authoritative,
    EvidenceOnly,
}

impl ClassSpec {
    /// Declares the class on a daemon's fake.
    pub(crate) fn declare(self, fake: &Fake) {
        match self {
            ClassSpec::Authoritative => fake.declare(Fake::authoritative()),
            ClassSpec::EvidenceOnly => {
                fake.declare(ProviderClass::EvidenceOnly);
                fake.look_up(Lookups::ByListing);
            }
        }
    }
}

/// `runtime_unreachable`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnreachableSpec {
    pub daemon: String,
    #[serde(rename = "for")]
    pub for_: Span,
}

/// `empty_listing_before_commit`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyListingSpec {
    pub key: String,
    pub kill_after: EntryKind,
    pub commits_after: Span,
}

/// `lose_receipt`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoseReceiptSpec {
    pub key: String,
}

/// `resolve`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveSpec {
    pub resource: String,
    pub action: Resolution,
    pub evidence: String,
    pub author: String,
    /// The key of an unknown Operation no owner holds, which keeps its own Lease on the
    /// resource: the resolution goes to it, not to an owner (F192).
    #[serde(default)]
    pub operation: Option<String>,
}

/// `owner`: the resource's newest owner, its state, whether it holds the resource, and the
/// keys of the Operations it owns.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerExpect {
    pub resource: String,
    pub state: String,
    pub held: bool,
    #[serde(default)]
    pub owns: Option<Vec<String>>,
}

/// `disposition`: the keyed Operation's last lookup's answer, and whether it proved an
/// absence.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispositionExpect {
    pub operation: String,
    pub kind: DispositionKind,
    #[serde(default)]
    pub proof: Option<bool>,
}

/// `checkpoint`: the resource's last sealed checkpoint, by the key of the checkpoint
/// Operation that sealed it, or none sealed (durability/checkpoint.md).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointExpect {
    pub resource: String,
    pub sealed: Option<String>,
}

/// `truth`: the effects the provider's truth ledger holds for the keyed Operation, or with no
/// `operation` across every daemon's ledger, of one `action` when it names one, such as
/// `checkpoint` for the captures taken (S23).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TruthExpect {
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    pub effects: usize,
}

impl World {
    /// The owners of `resource` on every daemon, oldest first.
    pub(crate) fn owners_of(&self, resource: &str) -> Vec<(usize, Operation)> {
        let mut owners = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            let Some(kernel) = &node.kernel else {
                continue;
            };
            for record in kernel.operations().filter(|r| {
                r.capability.as_str() == OWN
                    && r.arguments.get("id").and_then(Value::as_str) == Some(resource)
            }) {
                owners.push((index, record.clone()));
            }
        }
        owners.sort_by_key(|(_, r)| r.accepted_at);
        owners
    }

    /// Carries out `runtime_unreachable`.
    pub(crate) fn unreachable(&mut self, spec: &UnreachableSpec) -> Result<(), WorldError> {
        let index = self.node(&spec.daemon)?;
        self.nodes[index].fake.unreachable_for(spec.for_.0);
        Ok(())
    }

    /// Carries out `empty_listing_before_commit` on the daemon the step's submission goes
    /// to: the next write commits later, and the daemon dies after the keyed entry.
    pub(crate) fn empty_listing(
        &mut self,
        spec: &EmptyListingSpec,
        arguments: &serde_json::Map<String, Value>,
    ) -> Result<(), WorldError> {
        if spec.kill_after != EntryKind::EffectBegun {
            return Err(action(
                "empty_listing_before_commit kills after effect_begun, once the request is at the provider",
            ));
        }
        let index = self.authority(arguments)?;
        self.nodes[index]
            .fake
            .delay_next_commit(spec.commits_after.0);
        self.nodes[index].restart_after_kill = true;
        Ok(())
    }

    /// Kills and restarts each daemon a fault marked to die once the step's action is done,
    /// with its write in flight at the provider, and runs the world.
    pub(crate) fn restart_killed(&mut self) -> Result<(), WorldError> {
        for index in 0..self.nodes.len() {
            if self.nodes[index].restart_after_kill {
                self.nodes[index].restart_after_kill = false;
                self.restart(index)?;
                self.run()?;
            }
        }
        Ok(())
    }

    /// Carries out `resolve`.
    pub(crate) fn resolve_owner(&mut self, spec: &ResolveSpec) -> Result<(), WorldError> {
        let (index, owner) = match &spec.operation {
            Some(key) => self.one(key)?,
            None => self
                .owners_of(&spec.resource)
                .into_iter()
                .rfind(|(_, r)| !r.settled())
                .ok_or_else(|| action(format!("{} has no owner to resolve", spec.resource)))?,
        };
        let author: Principal = spec
            .author
            .parse()
            .map_err(|e| action(format!("the author: {e}")))?;
        let now = self.now;
        let key = sw_kernel::IntentKey::new(format!("resolve-{}", spec.resource))
            .map_err(|e| action(e.to_string()))?;
        let alias = self.nodes[index].alias.clone();
        if self.nodes[index].kernel.is_none() {
            return Err(action(format!("{alias} is down")));
        }
        let intent = OperationIntent::Resolve {
            key,
            resolution: spec.action,
            evidence: spec.evidence.clone(),
            operation: None,
        };
        // Through the world's call, so a kill or a power cut inside the delivery stops the
        // daemon as it does everywhere else; the person's answer is then lost with it.
        self.call(index, |k, _| k.deliver(owner.id, intent, &author, now))
            .map_err(|e| action(format!("the resolution: {e}")))?;
        self.run()
    }

    pub(crate) fn expect_owner(&self, want: &OwnerExpect) -> Result<(), String> {
        let (index, owner) = self
            .owners_of(&want.resource)
            .into_iter()
            .next_back()
            .ok_or_else(|| format!("{} has no owner", want.resource))?;
        let mut problems = Vec::new();
        if owner.state.as_str() != want.state {
            problems.push(format!(
                "the owner of {} is {}, want {}",
                want.resource,
                owner.state.as_str(),
                want.state
            ));
        }
        let held = self.nodes[index].kernel.as_ref().is_some_and(|k| {
            k.leases()
                .holder(sw_kernel::ResourceKind::Resource, &want.resource)
                .is_some_and(|l| l.holder == owner.id)
        });
        if held != want.held {
            problems.push(format!(
                "the owner of {} holds it: {held}, want {}",
                want.resource, want.held
            ));
        }
        if let Some(owns) = &want.owns {
            let mut owned: Vec<(sw_kernel::Seq, String)> = self.nodes[index]
                .kernel
                .as_ref()
                .map(|k| {
                    k.operations()
                        .filter(|r| r.owner == Some(owner.id))
                        .map(|r| (r.cursor, r.key.as_str().to_owned()))
                        .collect()
                })
                .unwrap_or_default();
            owned.sort();
            let owned: Vec<String> = owned.into_iter().map(|(_, k)| k).collect();
            if &owned != owns {
                problems.push(format!(
                    "the owner of {} owns {owned:?}, want {owns:?}",
                    want.resource
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    pub(crate) fn expect_checkpoint(&self, want: &CheckpointExpect) -> Result<(), String> {
        let sealed: Vec<String> = self
            .nodes
            .iter()
            .filter_map(|n| n.kernel.as_ref()?.checkpoint(&want.resource))
            .map(|s| s.key.as_str().to_owned())
            .collect();
        let found = sealed.last().cloned();
        if found == want.sealed {
            Ok(())
        } else {
            Err(format!(
                "the last sealed checkpoint of {} is {found:?}, want {:?}",
                want.resource, want.sealed
            ))
        }
    }

    pub(crate) fn expect_disposition(&self, want: &DispositionExpect) -> Result<(), String> {
        let (index, record) = self.one(&want.operation).map_err(|e| e.to_string())?;
        let journal = self.nodes[index]
            .kernel
            .as_ref()
            .map(|k| k.journal(record.id).to_vec())
            .unwrap_or_default();
        let last = journal.iter().rev().find_map(|e| match &e.body {
            Body::Receipt(r) => r.disposition.map(|d| (d, r.proves_absence())),
            _ => None,
        });
        let Some((kind, proved)) = last else {
            return Err(format!("{} has no lookup's answer", want.operation));
        };
        if kind != want.kind {
            return Err(format!(
                "{}'s last lookup answered {kind:?}, want {:?}",
                want.operation, want.kind
            ));
        }
        if let Some(proof) = want.proof
            && proof != proved
        {
            return Err(format!(
                "{}'s last answer proves an absence: {proved}, want {proof}",
                want.operation
            ));
        }
        Ok(())
    }

    pub(crate) fn expect_truth(&self, want: &TruthExpect) -> Result<(), String> {
        let effects = match &want.operation {
            Some(key) => {
                let (index, record) = self.one(key).map_err(|e| e.to_string())?;
                self.nodes[index]
                    .ledger()
                    .count(&sw_provider_fake::EffectFilter {
                        operation: Some(record.id),
                        action: want.action.clone(),
                    })
            }
            None => self
                .nodes
                .iter()
                .map(|n| {
                    n.ledger().count(&sw_provider_fake::EffectFilter {
                        operation: None,
                        action: want.action.clone(),
                    })
                })
                .sum(),
        };
        if effects == want.effects {
            Ok(())
        } else {
            Err(format!(
                "the provider performed {effects} effects{}{}, want {}",
                want.action
                    .as_ref()
                    .map(|a| format!(" of {a}"))
                    .unwrap_or_default(),
                want.operation
                    .as_ref()
                    .map(|o| format!(" for {o}"))
                    .unwrap_or_default(),
                want.effects
            ))
        }
    }
}

/// The ownership scenarios' setup capabilities: S16's machine stop, which acts under the
/// machine's owner, and S24's machine signal, a non-replayable write that holds its own Lease
/// under no owner (F192). Any other name is not the fake provider's.
pub(crate) fn capability(
    name: &str,
    fake: &Fake,
) -> Result<sw_kernel::CapabilityDecl, crate::capabilities::CapabilityError> {
    use crate::capabilities as caps;
    use jiff::SignedDuration;
    use serde_json::json;
    use std::sync::Arc;
    use sw_compute::LifecycleAction;
    use sw_kernel::{CapabilityDecl, Effect, LeaseDecl, Mode, ResourceKind};
    match name {
        crate::names::MACHINE_SIGNAL => {
            // A non-replayable write on a machine that holds its own workflow Lease, as
            // workspace.edit.v1 and qa.deploy.v1 do, under no owner: interrupted after it
            // happened, it ends unknown and keeps the Lease until a person resolves it (S24).
            let mut decl = CapabilityDecl::new(
                caps::name(crate::names::MACHINE_SIGNAL)?,
                caps::schema(caps::MACHINE_INPUT)?,
                caps::schema(caps::OUTPUT)?,
                Effect::NonReplayable(Arc::new(caps::Start {
                    fake: fake.clone(),
                    action: LifecycleAction::Start,
                })),
                fake.name(),
            );
            decl.leases = vec![LeaseDecl::member(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                "/machine",
                SignedDuration::from_mins(10),
            )];
            decl.resource = Some("/machine".into());
            Ok(decl)
        }
        sw_names::MACHINE_STOP_V1 => {
            let mut decl = CapabilityDecl::new(
                caps::name(sw_names::MACHINE_STOP_V1)?,
                caps::schema(caps::MACHINE_INPUT)?,
                caps::schema(caps::OUTPUT)?,
                Effect::ReconcilableWrite(Arc::new(caps::Start {
                    fake: fake.clone(),
                    action: LifecycleAction::Stop,
                })),
                fake.name(),
            );
            decl.leases = vec![caps::machine_lease()];
            decl.resource = Some("/machine".into());
            decl.publishes = vec!["machines".into(), "operation".into()];
            Ok(caps::interrupted(decl, json!({"machine": "fake/int-0001"})))
        }
        other => Err(caps::CapabilityError::Unknown(other.to_owned())),
    }
}
