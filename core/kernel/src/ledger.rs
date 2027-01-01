//! The ownership ledger (durability design, section 6; `durability/ownership-ledger.md`):
//! the `ownership` View, one row per resource the daemon owns or meets as unaccounted work.
//! It is a fold over the owner Operations and the Lease table, the Operations each owner
//! owns, and the resource fold, so it needs no store of its own and adds no kernel noun.
//!
//! A row names the owner, the state the provider last confirmed, the owned work in flight,
//! each Operation that stands unknown with its age and the resolutions it supports, the last
//! sealed checkpoint, and the one next action. Where the row stands is [`Standing`], derived
//! from the fold every read, so the Mac app, the CLI and an agent read the same answer:
//!
//! | From | Transition | To |
//! | --- | --- | --- |
//! | (live, never written) | observed | `unaccounted` |
//! | `unaccounted` | adopted: the owned write creates the owner | `in_flight` |
//! | (none) | the first owned write creates the owner | `in_flight` |
//! | `in_flight` | the owned work settles, and nothing else is in flight | `confirmed` |
//! | `confirmed` | an owned write is accepted | `in_flight` |
//! | `in_flight` | an owned Operation ends `outcome_unknown` | `unknown` |
//! | `unknown` | observe again or retry under the original attempt reopens it | `in_flight` |
//! | `unknown` | release with evidence of absence | `releasing` |
//! | `confirmed` | a releasing write succeeds | `releasing` |
//! | `releasing` | the owner settles | (no row) |
//!
//! An unknown outranks work in flight: a reopened Operation is in flight, and any other that
//! stands unknown keeps the row `unknown` until it is resolved too.

use std::collections::{BTreeMap, HashMap, HashSet};

use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};
use sw_digest::{Digest, Fold};
use sw_kernel_types::ResourceRows;

use crate::entry::{Body, DispositionKind};
use crate::error::{Code, Refusal};
use crate::fold::{Continuation, Coverage, CoverageStatus, Freshness, Omissions, ViewPage};
use crate::id::OperationId;
use crate::kernel::{Core, ViewRequest};
use crate::lease::ResourceKind;
use crate::operation::Operation;
use crate::owner::{OwnerAt, Resolution};
use crate::reason;
use crate::state::TerminalKind;

mod row;

use row::{
    AdoptAction, AdoptArguments, AdoptTitle, CheckpointRow, ConfirmedRow, FollowAction,
    FollowTitle, InFlightRow, LedgerRow, NextAction, Observed, OwnerRow, Resolutions,
    ResolveAction, UnknownRow, canonical_row_bytes,
};

pub use sw_kernel_types::ledger::VIEW;

/// Where one resource stands in the ledger, in the order rows are listed: the ones that
/// need a person first, so a budget cuts the settled rows before them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// An owned Operation ended `outcome_unknown` and no resolution settled it: the owner
    /// keeps the resource, and the person picks a supported resolution.
    Unknown,
    /// Live work this daemon never started: nothing owns it, and every write but an
    /// adoption is refused `SW_RESOURCE_UNACCOUNTED`.
    Unaccounted,
    /// The owner's release happened; it settles at its next step and the row goes.
    Releasing,
    /// Owned work is accepted, running, waiting or reopened by a resolution.
    InFlight,
    /// The owner holds the resource and nothing is in flight or unknown: the provider's
    /// last answer stands.
    Confirmed,
}

impl Standing {
    /// The row's state from what its owner holds, its unknowns and its work in flight.
    fn of(at: OwnerAt, unknowns: usize, in_flight: usize) -> Standing {
        match at {
            OwnerAt::Unowned => Standing::Unaccounted,
            OwnerAt::Releasing { .. } => Standing::Releasing,
            OwnerAt::Holding { .. } if unknowns > 0 => Standing::Unknown,
            OwnerAt::Holding { .. } if in_flight > 0 => Standing::InFlight,
            OwnerAt::Holding { .. } => Standing::Confirmed,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Standing::Unknown => "unknown",
            Standing::Unaccounted => "unaccounted",
            Standing::Releasing => "releasing",
            Standing::InFlight => "in_flight",
            Standing::Confirmed => "confirmed",
        }
    }
}

/// The last checkpoint sealed over a resource, as the checkpoint fold keeps it
/// ([`crate::checkpoint::Sealed`]): `none` until one is; then the checkpoint Operation, when
/// its seal was recorded, its age and, once checkpoint export writes one, where.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Checkpoint {
    None,
    Sealed {
        operation: OperationId,
        at: Timestamp,
        age_seconds: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        location: Option<String>,
    },
}

/// Every resource a resource-naming View holds a row for, borrowing strings directly from
/// the View's in-memory rows without sorting or copying.
fn observed(core: &Core) -> HashMap<&str, Observed<'_>> {
    let mut seen = HashMap::new();
    for folded in core.views.values() {
        let Some(named) = &folded.decl.resources else {
            continue;
        };
        for (_, row) in folded.default.values() {
            let Some(name) = row.current.pointer(&named.name).and_then(Value::as_str) else {
                continue;
            };
            seen.insert(
                core.leases.held_key(ResourceKind::Resource, name),
                observed_from_row(named, &row.current, row.observed_at),
            );
        }
    }
    seen
}

fn observed_from_row<'a>(named: &ResourceRows, row: &'a Value, at: Timestamp) -> Observed<'a> {
    let state = row.pointer(&named.state).and_then(Value::as_str);
    let live = state.is_some_and(|s| !named.at_rest.iter().any(|r| r == s));
    Observed::new(at, live, state)
}

/// When the entry of `kind` last written in `record`'s journal was written.
fn written_at(core: &Core, record: &Operation, wanted: fn(&Body) -> bool) -> Timestamp {
    core.journal_of(record.id)
        .iter()
        .rev()
        .find(|e| wanted(&e.body))
        .map_or(record.accepted_at, |e| e.at)
}

/// Since when `record` has stood unknown: its first `outcome_unknown` result, so a
/// resolution that observed again and still could not say does not reset the age.
fn unknown_since(core: &Core, record: &Operation) -> Timestamp {
    core.journal_of(record.id)
        .iter()
        .find(
            |e| matches!(&e.body, Body::Result(result) if result.outcome_unknown_of(record.effect)),
        )
        .map_or(record.accepted_at, |e| e.at)
}

fn seconds(since: Timestamp, now: Timestamp) -> i64 {
    now.duration_since(since).as_secs().max(0)
}

/// The capability that adopts unaccounted work and the argument that names the resource:
/// the Decision's resource member, else the member its owned Lease names.
fn adoption(core: &Core) -> Option<(String, String)> {
    core.registry.decls().find(|d| d.adopts).and_then(|d| {
        let pointer =
            d.resource
                .as_ref()
                .and_then(|r| r.pointer())
                .map(str::to_owned)
                .or_else(|| {
                    d.leases.iter().find(|l| l.owned).and_then(|l| match &l.on {
                        crate::registry::LeaseOn::Member(pointer)
                        | crate::registry::LeaseOn::Machine(pointer) => Some(pointer.clone()),
                        crate::registry::LeaseOn::Fixed(_)
                        | crate::registry::LeaseOn::Derived(_) => None,
                    })
                })?;
        Some((
            d.name.to_string(),
            pointer.trim_start_matches('/').to_owned(),
        ))
    })
}

fn checkpoint_row<'a>(core: &'a Core, resource: &str, now: Timestamp) -> CheckpointRow<'a> {
    core.checkpoints
        .of(resource)
        .map_or(CheckpointRow::None, |sealed| CheckpointRow::Sealed {
            age_seconds: seconds(sealed.at, now),
            at: sealed.at,
            location: sealed
                .location
                .as_deref()
                .or_else(|| sealed.capture.get("location").and_then(Value::as_str)),
            operation: sealed.checkpoint,
        })
}

fn in_flight_row(record: &Operation) -> InFlightRow<'_> {
    let budget_ends = record
        .receipts
        .last()
        .filter(|r| r.disposition == Some(DispositionKind::Pending))
        .and_then(|r| r.observation.as_ref())
        .and_then(|o| o.budget_ends);
    InFlightRow {
        budget_ends,
        capability: &record.capability,
        operation: record.id,
        reopened_by: record.reopened.map(Resolution::as_str),
        since: record.accepted_at,
        state: record.state.as_str(),
    }
}

fn unknown_row<'a>(
    core: &'a Core,
    to: OperationId,
    record: &'a Operation,
    supported: &'static [Resolution],
    now: Timestamp,
) -> UnknownRow<'a> {
    let since = unknown_since(core, record);
    let error = record.result.as_ref().and_then(|r| r.error.as_ref());
    let first = supported
        .first()
        .copied()
        .unwrap_or(Resolution::ReleaseWithAbsence);
    UnknownRow {
        age_seconds: seconds(since, now),
        capability: &record.capability,
        message: error.map(|e| e.message.as_str()),
        next_action: ResolveAction {
            owner: to,
            unknown: record.id,
            resolution: first,
        },
        operation: record.id,
        reason: error.map(|e| e.reason.as_str()),
        resolutions: Resolutions(supported),
        since,
    }
}

enum EntryKind<'a> {
    Owned {
        owner: &'a Operation,
        owned: Vec<&'a Operation>,
    },
    Kept {
        record: &'a Operation,
    },
    Unaccounted,
}

struct LedgerEntry<'a> {
    standing: Standing,
    resource: &'a str,
    kind: EntryKind<'a>,
}

fn build_row<'a>(
    core: &'a Core,
    entry: &LedgerEntry<'a>,
    seen: Option<Observed<'a>>,
    adopt: Option<&'a (String, String)>,
    now: Timestamp,
) -> LedgerRow<'a> {
    match &entry.kind {
        EntryKind::Owned { owner, owned } => {
            let unknowns: Vec<UnknownRow<'a>> = owned
                .iter()
                .copied()
                .filter(|r| r.settled() && r.outcome_unknown())
                .map(|r| unknown_row(core, owner.id, r, Resolution::supported(r.effect), now))
                .collect();
            let in_flight_ops: Vec<&Operation> =
                owned.iter().copied().filter(|r| !r.settled()).collect();
            let confirmed = owned
                .iter()
                .rev()
                .find(|r| {
                    r.settled()
                        && r.result
                            .as_ref()
                            .is_some_and(|x| x.state == TerminalKind::Succeeded)
                })
                .map(|r| ConfirmedRow {
                    at: written_at(core, r, |b| matches!(b, Body::Result(_))),
                    capability: &r.capability,
                    operation: r.id,
                    summary: r.result.as_ref().map(|x| x.summary.as_str()),
                });
            let next_action = match entry.standing {
                Standing::Unknown => unknowns.first().map(|u| NextAction::Resolve(u.next_action)),
                Standing::InFlight => in_flight_ops.first().map(|r| {
                    NextAction::Follow(FollowAction {
                        kind: "operation",
                        operation: r.id,
                        title: FollowTitle(r.id),
                    })
                }),
                Standing::Unaccounted | Standing::Releasing | Standing::Confirmed => None,
            };
            LedgerRow {
                checkpoint: checkpoint_row(core, entry.resource, now),
                confirmed,
                in_flight: in_flight_ops.into_iter().map(in_flight_row).collect(),
                next_action,
                observed: seen,
                owner: Some(OwnerRow {
                    key: &owner.key,
                    operation: owner.id,
                    since: owner.accepted_at,
                }),
                resource: entry.resource,
                standing: entry.standing,
                unknowns,
            }
        }
        EntryKind::Kept { record } => {
            let unknown = unknown_row(
                core,
                record.id,
                record,
                &[Resolution::ReleaseWithAbsence],
                now,
            );
            let next_action = Some(NextAction::Resolve(unknown.next_action));
            LedgerRow {
                checkpoint: checkpoint_row(core, entry.resource, now),
                confirmed: None,
                in_flight: Vec::new(),
                next_action,
                observed: seen,
                owner: None,
                resource: entry.resource,
                standing: Standing::Unknown,
                unknowns: vec![unknown],
            }
        }
        EntryKind::Unaccounted => {
            let next_action = adopt.map(|(capability, member)| {
                NextAction::Adopt(AdoptAction {
                    arguments: AdoptArguments {
                        member: member.as_str(),
                        resource: entry.resource,
                    },
                    capability: capability.as_str(),
                    kind: "operation",
                    title: AdoptTitle(entry.resource),
                })
            });
            LedgerRow {
                checkpoint: checkpoint_row(core, entry.resource, now),
                confirmed: None,
                in_flight: Vec::new(),
                next_action,
                observed: seen,
                owner: None,
                resource: entry.resource,
                standing: Standing::Unaccounted,
                unknowns: Vec::new(),
            }
        }
    }
}

/// Collects every ledger entry in standing-then-resource order in a single pass over
/// `core.records`, along with the per-standing counts.
fn collect_entries(core: &Core) -> (Vec<LedgerEntry<'_>>, BTreeMap<String, u64>) {
    let mut owners: Vec<&Operation> = Vec::new();
    let mut owned_by: HashMap<OperationId, Vec<&Operation>> = HashMap::new();
    let mut kept_records: Vec<&Operation> = Vec::new();
    for record in core.records.values() {
        if crate::owner::is_owner(record) && !record.settled() {
            owners.push(record);
        }
        if let Some(owner) = record.owner {
            owned_by.entry(owner).or_default().push(record);
        }
        if crate::owner::keeps_its_own(record) {
            kept_records.push(record);
        }
    }

    let mut entries: Vec<LedgerEntry<'_>> = Vec::with_capacity(
        owners
            .len()
            .saturating_add(core.resources.iter().size_hint().0),
    );
    let mut owned_names: HashSet<&str> = HashSet::with_capacity(owners.len());
    let (mut n_unknown, mut n_unaccounted, mut n_releasing, mut n_in_flight, mut n_confirmed) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut bump = |s: Standing| match s {
        Standing::Unknown => n_unknown += 1,
        Standing::Unaccounted => n_unaccounted += 1,
        Standing::Releasing => n_releasing += 1,
        Standing::InFlight => n_in_flight += 1,
        Standing::Confirmed => n_confirmed += 1,
    };

    for owner in owners {
        let Some(resource) = owner.arguments.get("id").and_then(Value::as_str) else {
            continue;
        };
        let at = OwnerAt::of(core, ResourceKind::Resource, resource);
        // An owner the Lease table no longer names is one whose Lease went with a release
        // already folded: it settles at its next step.
        let at = match at {
            OwnerAt::Holding { owner: o, .. } | OwnerAt::Releasing { owner: o, .. }
                if o == owner.id =>
            {
                at
            }
            OwnerAt::Unowned | OwnerAt::Holding { .. } | OwnerAt::Releasing { .. } => continue,
        };
        owned_names.insert(resource);
        let mut owned = owned_by.remove(&owner.id).unwrap_or_default();
        owned.sort_by_key(|r| r.cursor);
        let unknowns = owned
            .iter()
            .filter(|r| r.settled() && r.outcome_unknown())
            .count();
        let in_flight = owned.iter().filter(|r| !r.settled()).count();
        let standing = Standing::of(at, unknowns, in_flight);
        bump(standing);
        entries.push(LedgerEntry {
            standing,
            resource,
            kind: EntryKind::Owned { owner, owned },
        });
    }

    // A Lease an unknown no owner holds kept (F192): a row of its own, with no owner, which
    // a person's release delivered to the unknown Operation ends.
    for record in kept_records {
        for lease in crate::owner::kept(core, record) {
            let Some(lease) = core.leases.find(lease) else {
                continue;
            };
            bump(Standing::Unknown);
            entries.push(LedgerEntry {
                standing: Standing::Unknown,
                resource: lease.resource.id.as_str(),
                kind: EntryKind::Kept { record },
            });
        }
    }

    for (name, record) in core.resources.iter() {
        if !record.unaccounted()
            || owned_names.contains(core.leases.held_key(ResourceKind::Resource, name))
        {
            continue;
        }
        bump(Standing::Unaccounted);
        entries.push(LedgerEntry {
            standing: Standing::Unaccounted,
            resource: name,
            kind: EntryKind::Unaccounted,
        });
    }

    entries.sort_by(|a, b| (a.standing, a.resource).cmp(&(b.standing, b.resource)));

    let mut counts = BTreeMap::new();
    for (standing, n) in [
        (Standing::Unknown, n_unknown),
        (Standing::Unaccounted, n_unaccounted),
        (Standing::Releasing, n_releasing),
        (Standing::InFlight, n_in_flight),
        (Standing::Confirmed, n_confirmed),
    ] {
        if n > 0 {
            counts.insert(standing.as_str().to_owned(), n);
        }
    }
    (entries, counts)
}

/// One paged read of the `ownership` View, folded directly from memory without building
/// `serde_json::Value` trees for rows outside the requested page.
pub(crate) fn page(
    core: &Core,
    request: &ViewRequest,
    now: Timestamp,
) -> Result<ViewPage, Refusal> {
    let fold: Digest<Fold> = sw_digest::digest(&json!({"view": VIEW, "builtin": true}).to_string())
        .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    let cursor = crate::kernel::cursor(core);
    let (entries, counts) = collect_entries(core);
    let seen_map = observed(core);
    let adopt = adoption(core);

    let budget = request.budget;
    let mut kept_rows = Vec::new();
    let mut omissions = Omissions::default();
    let mut used = 0usize;

    for (position, entry) in entries.iter().enumerate().skip(request.offset) {
        let seen = seen_map.get(entry.resource).copied();
        let row = build_row(core, entry, seen, adopt.as_ref(), now);
        if budget.bytes.is_none()
            && omissions.continuation.is_none()
            && (kept_rows.is_empty() || budget.rows.is_none_or(|max| kept_rows.len() < max))
        {
            kept_rows.push(
                serde_json::to_value(&row).map_err(|e| {
                    Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string())
                })?,
            );
            continue;
        }
        let n = canonical_row_bytes(&row);
        let over = budget.rows.is_some_and(|max| kept_rows.len() >= max)
            || budget.bytes.is_some_and(|max| used.saturating_add(n) > max);
        if omissions.continuation.is_none() && (!over || kept_rows.is_empty()) {
            kept_rows.push(
                serde_json::to_value(&row).map_err(|e| {
                    Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string())
                })?,
            );
            used = used.saturating_add(n);
            continue;
        }
        if omissions.continuation.is_none() {
            omissions.continuation = Some(Continuation {
                at: cursor,
                offset: position,
            });
        }
        omissions.rows += 1;
        omissions.bytes = omissions.bytes.saturating_add(n);
    }

    Ok(ViewPage {
        view: VIEW.to_owned(),
        fold,
        cursor,
        budget,
        rows: kept_rows,
        coverage: vec![Coverage {
            source: format!("kernel:{}", core.daemon),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: true,
            observed_at: None,
            received_at: None,
            detail: None,
        }],
        omissions,
        skipped: Vec::new(),
        scope: Some(json!({
            "authority": core.daemon.to_string(),
            "standings": counts,
        })),
        current: None,
        contradictions: Vec::new(),
        evidence: Vec::new(),
        arguments: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::LeaseId;
    use crate::principal::{CapabilityName, IntentKey};

    #[test]
    fn a_row_stands_by_its_owner_then_its_unknowns_then_its_work() {
        let id = |n: u64| -> OperationId {
            format!("op_01M6GYS6C0M7YS9YKMV4BFD8M{}", char::from(b'A' + n as u8))
                .parse()
                .expect("an op_ ID")
        };
        let lease: LeaseId = "ls_01M6GYS6C02XG6WCWWGYG9P569".parse().expect("a ls_ ID");
        let holding = OwnerAt::Holding {
            owner: id(0),
            lease,
        };
        let releasing = OwnerAt::Releasing {
            owner: id(0),
            lease,
        };
        assert_eq!(Standing::of(OwnerAt::Unowned, 0, 0), Standing::Unaccounted);
        assert_eq!(Standing::of(releasing, 1, 1), Standing::Releasing);
        assert_eq!(Standing::of(holding, 1, 1), Standing::Unknown);
        assert_eq!(Standing::of(holding, 0, 1), Standing::InFlight);
        assert_eq!(Standing::of(holding, 0, 0), Standing::Confirmed);
        assert!(
            Standing::Unknown < Standing::Confirmed,
            "a person's rows first"
        );
        assert_eq!(
            serde_json::to_value(Checkpoint::None).expect("json"),
            json!({"state": "none"})
        );
    }

    #[test]
    fn canonical_row_bytes_matches_jcs_canonical_len_across_row_shapes() {
        let op: OperationId = "op_01M6GYS6C0M7YS9YKMV4BFD8MA".parse().expect("op");
        let owner_op: OperationId = "op_01M6GYS6C0M7YS9YKMV4BFD8MB".parse().expect("op");
        let cp_op: OperationId = "op_01M6GYS6C0M7YS9YKMV4BFD8MC".parse().expect("op");
        let key = IntentKey::new("owner/resource/fake/int-00001").expect("key");
        let cap = CapabilityName::new("machine.start.v1").expect("cap");
        let now: Timestamp = "2026-11-26T03:00:00Z".parse().expect("ts");

        let rows = vec![
            LedgerRow {
                checkpoint: CheckpointRow::None,
                confirmed: None,
                in_flight: Vec::new(),
                next_action: Some(NextAction::Adopt(AdoptAction {
                    arguments: AdoptArguments {
                        member: "machine",
                        resource: "fake/int-00001",
                    },
                    capability: "machine.adopt.v1",
                    kind: "operation",
                    title: AdoptTitle("fake/int-00001"),
                })),
                observed: Some(Observed::new(now, true, Some("running"))),
                owner: None,
                resource: "fake/int-00001",
                standing: Standing::Unaccounted,
                unknowns: Vec::new(),
            },
            LedgerRow {
                checkpoint: CheckpointRow::Sealed {
                    age_seconds: 42,
                    at: now,
                    location: Some("/var/lib/forge/cp \"quoted\"\nline"),
                    operation: cp_op,
                },
                confirmed: Some(ConfirmedRow {
                    at: now,
                    capability: &cap,
                    operation: op,
                    summary: Some("Started fake/int-00002."),
                }),
                in_flight: vec![InFlightRow {
                    budget_ends: Some(now),
                    capability: &cap,
                    operation: op,
                    reopened_by: Some("observe_again"),
                    since: now,
                    state: "running",
                }],
                next_action: Some(NextAction::Resolve(ResolveAction {
                    owner: owner_op,
                    unknown: op,
                    resolution: Resolution::ObserveAgain,
                })),
                observed: Some(Observed::new(now, false, None)),
                owner: Some(OwnerRow {
                    key: &key,
                    operation: owner_op,
                    since: now,
                }),
                resource: "fake/int-00002",
                standing: Standing::Unknown,
                unknowns: vec![UnknownRow {
                    age_seconds: 120,
                    capability: &cap,
                    message: Some("lost answer\twith\u{0007}ctrl"),
                    next_action: ResolveAction {
                        owner: owner_op,
                        unknown: op,
                        resolution: Resolution::ObserveAgain,
                    },
                    operation: op,
                    reason: Some("SW_OUTCOME_UNKNOWN"),
                    resolutions: Resolutions(&Resolution::ALL),
                    since: now,
                }],
            },
            LedgerRow {
                checkpoint: CheckpointRow::Sealed {
                    age_seconds: 0,
                    at: now,
                    location: None,
                    operation: cp_op,
                },
                confirmed: None,
                in_flight: Vec::new(),
                next_action: Some(NextAction::Follow(FollowAction {
                    kind: "operation",
                    operation: op,
                    title: FollowTitle(op),
                })),
                observed: None,
                owner: Some(OwnerRow {
                    key: &key,
                    operation: owner_op,
                    since: now,
                }),
                resource: "fake/int-00003",
                standing: Standing::InFlight,
                unknowns: Vec::new(),
            },
        ];

        for row in &rows {
            let value = serde_json::to_value(row).expect("to_value");
            let expected = sw_digest::canonical_len(&value.to_string()).expect("canonical_len");
            assert_eq!(canonical_row_bytes(row), expected);
        }
    }

    #[test]
    fn canonical_value_len_matches_jcs_canonical_len_across_value_shapes() {
        let samples = vec![
            serde_json::Value::Null,
            serde_json::json!(true),
            serde_json::json!(false),
            serde_json::json!(0),
            serde_json::json!(-0.0),
            serde_json::json!(0.0),
            serde_json::json!(1.0),
            serde_json::json!(-1.5),
            serde_json::json!(1e20),
            serde_json::json!(1e-7),
            serde_json::json!(std::f64::consts::PI),
            serde_json::json!(9_007_199_254_740_991_i64),
            serde_json::json!(-9_007_199_254_740_991_i64),
            serde_json::json!(9_007_199_254_740_992_i64),
            serde_json::json!(-9_007_199_254_740_992_i64),
            serde_json::json!(u64::MAX),
            serde_json::json!(i64::MIN),
            serde_json::json!(""),
            serde_json::json!("plain ascii"),
            serde_json::json!("\"\\\u{0008}\u{000c}\n\r\t"),
            serde_json::json!("\u{0000}\u{0001}\u{000b}\u{001f}"),
            serde_json::json!("café 日本語 🌍 e\u{0301}"),
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::json!([null, true, false, 0, -0.0, "", "\u{0007}", "λ"]),
            serde_json::json!({
                "z": { "b": [1, 2.5, -0.0], "a": "" },
                "a": "quote\"slash\\ctrl\u{001b}",
                "é": { "empty": {}, "arr": [] },
                "🚀": 42,
            }),
        ];
        for val in &samples {
            let expected = sw_digest::canonical_len(&val.to_string()).expect("canonical_len");
            let actual = crate::fold::canonical_value_len(val);
            assert_eq!(actual, expected, "mismatch for value {val}");
        }
    }
}
