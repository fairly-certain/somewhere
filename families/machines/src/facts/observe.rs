//! `facts.observe.v1`'s handler and what a read that named a repository answers about its
//! checkout. Moved from `facts.rs` unchanged.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::GuestPath;
use sw_kernel_types::{EffectCall, EffectError, Receipt};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use super::{Checkout, Collected, FactGroup, FactsArguments, Frame, collect, non_empty, rows};
use crate::handlers::Instances;
use crate::target::Target;
use crate::verb::{Failure, Out, described, of_receipt};

/// A guest read's output, as `facts.observe.v1`, the build plan and the build records name
/// it: the machine, the subject, its state and status, and its rows.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct GuestRead {
    #[schemars(schema_with = "sw_verb::schema::string")]
    machine: Value,
    #[schemars(schema_with = "sw_verb::schema::string")]
    subject: Value,
    #[schemars(schema_with = "sw_verb::schema::string")]
    state: Value,
    #[schemars(schema_with = "sw_verb::schema::string")]
    status: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    rows: Value,
}

/// What a read that named a repository answers about its checkout, in the result itself,
/// so one call verifies a branch without a second read of the facts View. The guest's
/// document holds no base branch, so the answer names none.
#[derive(Debug, Clone)]
enum RepoCheckout<'a> {
    /// No repository was named, or its checkout group was not asked for.
    NotAsked,
    /// The guest read the checkout of `repo`.
    Read {
        repo: &'a GuestPath,
        checkout: &'a Checkout,
    },
    /// The guest was asked for `repo` and returned no checkout.
    NotReturned { repo: &'a GuestPath },
    /// The read did not reach the guest's facts; its detail says why.
    Unread,
}

impl<'a> RepoCheckout<'a> {
    fn of(
        repo: Option<&'a GuestPath>,
        groups: &BTreeSet<FactGroup>,
        collected: &'a Collected,
    ) -> Self {
        let Some(repo) = repo else {
            return RepoCheckout::NotAsked;
        };
        if !groups.is_empty() && !groups.contains(&FactGroup::Checkout) {
            return RepoCheckout::NotAsked;
        }
        match &collected.facts {
            None => RepoCheckout::Unread,
            Some(facts) => match &facts.checkout {
                Some(checkout) => RepoCheckout::Read { repo, checkout },
                None => RepoCheckout::NotReturned { repo },
            },
        }
    }

    /// The `checkout` member of the result: the repository's branch, head and whether its
    /// working tree has changes.
    fn member(&self) -> Option<Value> {
        match self {
            RepoCheckout::NotAsked | RepoCheckout::Unread => None,
            RepoCheckout::Read { repo, checkout } => Some(json!({
                "repo": repo,
                "path": non_empty(&checkout.path),
                "present": checkout.present,
                "branch": non_empty(&checkout.branch),
                "head": non_empty(&checkout.commit),
                "changed": checkout.changed,
                "dirty": checkout.changed > 0,
            })),
            RepoCheckout::NotReturned { repo } => Some(json!({
                "repo": repo,
                "present": false,
                "detail": format!("The guest returned no checkout for {repo}: name it by its path under ~/stack, such as services/api."),
            })),
        }
    }

    /// The read's summary: the checkout first, when one was asked for, and where the other
    /// groups are.
    fn summary(&self, machine: &str, groups: &BTreeSet<FactGroup>) -> String {
        let view = format!(
            "read the facts View with ?subject={machine} for them within the agent budget."
        );
        let others = groups.is_empty()
            || groups
                .iter()
                .any(|g| !matches!(g, FactGroup::Checkout | FactGroup::Identity));
        let rest = |lead: String| {
            if others {
                format!("{lead} For the other groups, {view}")
            } else {
                lead
            }
        };
        match self {
            RepoCheckout::NotAsked | RepoCheckout::Unread => {
                format!("Read the facts of {machine}; {view}")
            }
            RepoCheckout::Read { repo, checkout } if checkout.present => {
                let branch = if checkout.branch.is_empty() {
                    "no branch (a detached head)".to_owned()
                } else {
                    format!("branch {}", checkout.branch)
                };
                let head = if checkout.commit.is_empty() {
                    String::new()
                } else {
                    format!(" at {}", checkout.commit)
                };
                let tree = match checkout.changed {
                    0 => "clean".to_owned(),
                    1 => "dirty: 1 changed file".to_owned(),
                    n => format!("dirty: {n} changed files"),
                };
                rest(format!("{repo} on {machine} is on {branch}{head}, {tree}."))
            }
            RepoCheckout::Read { repo, .. } => rest(format!(
                "{repo} is not checked out on {machine}: the guest reports no such checkout."
            )),
            RepoCheckout::NotReturned { repo } => rest(format!(
                "The guest of {machine} returned no checkout for {repo}: name it by its path under ~/stack, such as services/api."
            )),
        }
    }
}

/// `facts.observe.v1`'s handler.
pub(crate) struct Observe {
    pub(crate) instances: Arc<Instances>,
}

impl Observe {
    async fn effect(
        &self,
        read: FactsArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let op = sw_compute::OperationContext::of(&call, None);
        let target = Target::resolve(
            &self.instances,
            &op,
            &read.machine,
            read.instance.as_deref(),
            call.context,
            call.delegation.is_some(),
        )
        .await?;
        let groups: BTreeSet<FactGroup> = read.fields.iter().copied().collect();
        let collected = collect(&target, read.repo.as_ref(), &groups).await;
        if let Some(version) = collected
            .facts
            .as_ref()
            .map(|f| f.identity.sw_version.trim())
            .filter(|v| !v.is_empty())
        {
            self.instances
                .record_guestd_version(&target.instance, &target.qualified, version);
        }
        let state = collected.reached.state().to_owned();
        let subject = target.qualified.clone();
        let frame = Frame {
            subject: &subject,
            machine: &target.qualified,
            state: &state,
            external_id: target.resource.external_id.as_deref(),
        };
        let rows = rows(&frame, &collected, &groups, read.repo.as_ref());
        let answer = RepoCheckout::of(read.repo.as_ref(), &groups, &collected);
        let summary = match &collected.detail {
            Some(detail) => detail.clone(),
            None => answer.summary(&target.qualified, &groups),
        };
        let provider = format!("guest:{}", target.qualified);
        // The read record leads the document as it does Go's: what was read, from
        // where, and how far the read reached; the facts and their rows follow.
        let record = json!({
            "kind": "facts",
            "source": provider,
            "machine": target.qualified,
            "repo": read.repo,
            "fields": groups,
            "state": state,
            "status": collected.reached.status(),
            "detail": collected.detail,
            "boot_id": collected.facts.as_ref().map(|f| f.identity.boot_id.clone()),
            "external_id": target.resource.external_id,
        });
        let mut output = Map::new();
        output.insert("read".into(), record);
        output.insert("instance".into(), json!(target.instance));
        output.insert("subject".into(), json!(subject));
        output.insert("rows".into(), Value::Array(rows));
        if let Some(checkout) = answer.member() {
            output.insert("checkout".into(), checkout);
        }
        output.insert("facts".into(), collected.document.unwrap_or(Value::Null));
        Ok(Receipt {
            provider,
            native: json!({"instance": target.instance, "status": collected.reached.status()}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl Verb for Observe {
    const NAME: &'static str = "facts.observe.v1";
    type Input = FactsArguments;
    type Output = Out<GuestRead>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        read: FactsArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<GuestRead>>, Failure> {
        of_receipt(self.effect(read, call).await?, Out::new)
    }
}
