//! Where each member of a pool stands, folded from the Operations that act on it: the fills
//! that made it, the borrows that lent it, the returns and the resets. Nothing else keeps the
//! state, so a restarted daemon reads it again from its log.
//!
//! A member's standing is [`MemberAt`], read from its newest borrow that lent it:
//!
//! - **Free**: no borrow ever lent it, or the reset of the newest one succeeded.
//! - **Leased**: the newest borrow has not settled. Its Operation holds the member's exclusive
//!   sub-Lease under the machine's owner, so no second borrow can hold it.
//! - **Resetting**: the newest borrow settled, by a return, a cancel, or the failure the
//!   kernel gives what waits under a run whose delegation ended, and its reset has not
//!   succeeded yet. The pool's recurring read submits the reset.
//! - **Broken**: the reset of the newest borrow failed. The member stays out of the pool.
//!
//! A borrow that was refused before it lent, for a member that was not free, lent nothing and
//! is left out.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compose::OperationSummary;
use sw_kernel_types::{OperationState, Terminal, TerminalKind};

use crate::config::{Pool, Pools};

/// An Operation as the fold reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub id: String,
    pub capability: String,
    pub principal: String,
    pub arguments: Value,
    pub accepted_at: Timestamp,
    pub ended: Option<Ended>,
}

/// How a settled Operation ended.
#[derive(Debug, Clone, PartialEq)]
pub struct Ended {
    pub state: TerminalKind,
    pub reason: Option<String>,
    pub output: Map<String, Value>,
}

impl Record {
    /// The record of `op`.
    pub fn of(op: &OperationSummary) -> Self {
        let ended = match &op.state {
            OperationState::Live(_) => None,
            OperationState::Settled(terminal) => {
                let (state, reason) = match terminal {
                    Terminal::Succeeded => (TerminalKind::Succeeded, None),
                    Terminal::Failed(r) => (TerminalKind::Failed, Some(r.to_string())),
                    Terminal::Cancelled => (TerminalKind::Cancelled, None),
                    Terminal::Faulted(r) => (TerminalKind::Faulted, Some(r.to_string())),
                    Terminal::OutcomeUnknown => (TerminalKind::OutcomeUnknown, None),
                };
                Some(Ended {
                    state,
                    reason,
                    output: op.result_output.clone().unwrap_or_default(),
                })
            }
        };
        Self {
            id: op.id.to_string(),
            capability: op.capability.to_string(),
            principal: op.principal.to_string(),
            arguments: op.arguments.clone(),
            accepted_at: op.accepted_at,
            ended,
        }
    }

    pub(crate) fn text(&self, member: &str) -> Option<&str> {
        self.arguments.get(member).and_then(Value::as_str)
    }

    fn succeeded(&self) -> bool {
        self.ended
            .as_ref()
            .is_some_and(|e| e.state == TerminalKind::Succeeded)
    }

    /// Whether a borrow lent its member: it has not settled, or it settled any way but a
    /// refusal of the pool's own before it lent.
    fn lent(&self) -> bool {
        match &self.ended {
            None => true,
            Some(ended) => !ended
                .reason
                .as_deref()
                .is_some_and(|r| r.starts_with("SW_POOL_")),
        }
    }
}

/// One member as a fill made it: its machine as the machines View names it, its instance and
/// its own clean checkpoint, the seal a reset reverts it to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub pool: String,
    pub machine: String,
    pub instance: String,
    pub checkpoint: String,
}

impl Member {
    /// Whether `name` names this member: either its full machine name (`<instance>/<name>`) or its
    /// bare machine name (`<name>`). A name qualified with a different prefix does not match.
    pub fn matches(&self, name: &str) -> bool {
        self.machine == name
            || self
                .machine
                .rsplit_once('/')
                .is_some_and(|(_, bare)| bare == name)
    }
}

/// Where a member stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberAt {
    Free,
    Leased {
        borrow: String,
        run: String,
        since: Timestamp,
    },
    Resetting {
        borrow: String,
        run: String,
        reset: Option<String>,
    },
    Broken {
        borrow: String,
        reset: String,
        reason: String,
    },
}

impl MemberAt {
    pub fn word(&self) -> &'static str {
        match self {
            MemberAt::Free => "free",
            MemberAt::Leased { .. } => "leased",
            MemberAt::Resetting { .. } => "resetting",
            MemberAt::Broken { .. } => "broken",
        }
    }
}

/// A reset the pool's read asks for: the member, its clean checkpoint, and the borrow it
/// follows, which keys it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetDue {
    pub pool: String,
    pub member: String,
    pub instance: String,
    pub checkpoint: String,
    pub borrow: String,
    pub run: String,
}

/// The pools' Operations, read once.
#[derive(Debug, Clone, Default)]
pub struct Ledger {
    pub fills: Vec<Record>,
    pub borrows: Vec<Record>,
    pub returns: Vec<Record>,
    pub resets: Vec<Record>,
}

impl Ledger {
    /// Reconcile old kind-qualified rows on the private read copy. The fill and
    /// reset record their own instance. A borrow has only a selector, so consult
    /// only the successful fills already present at its position in the journal.
    pub(crate) fn replay(
        records: impl IntoIterator<Item = Record>,
        kinds: &BTreeMap<String, String>,
    ) -> Result<Self, crate::PoolFailure> {
        let mut owners = BTreeMap::<(String, String), BTreeSet<String>>::new();
        let mut ledger = Self::default();
        for mut record in records {
            match record.capability.as_str() {
                crate::FILL if record.succeeded() => {
                    let rows = record
                        .ended
                        .as_mut()
                        .and_then(|end| end.output.get_mut("fill"))
                        .and_then(|fill| fill.get_mut("members"))
                        .and_then(Value::as_array_mut);
                    for row in rows.into_iter().flatten() {
                        let Ok(member) = serde_json::from_value::<Member>(row.clone()) else {
                            continue;
                        };
                        let Some((_, name)) = member.machine.split_once('/') else {
                            continue;
                        };
                        let machine = format!("{}/{name}", member.instance);
                        let mut register = |alias: String| {
                            owners
                                .entry((member.pool.clone(), alias))
                                .or_default()
                                .insert(machine.clone());
                        };
                        register(name.to_owned());
                        register(member.machine.clone());
                        register(machine.clone());
                        if let Some(kind) = kinds.get(&member.instance) {
                            register(format!("{kind}/{name}"));
                        }
                        row["machine"] = Value::String(machine);
                    }
                }
                crate::BORROW if record.lent() => {
                    if let (Some(pool), Some(selector)) =
                        (record.text("pool"), record.text("member"))
                        && let Some(matches) = owners.get(&(pool.to_owned(), selector.to_owned()))
                        && !matches.contains(selector)
                    {
                        if matches.len() != 1 {
                            return Err(crate::PoolFailure::NotAMember {
                                pool: pool.to_owned(),
                                member: selector.to_owned(),
                                members: matches.iter().cloned().collect::<Vec<_>>().join(", "),
                            });
                        }
                        if let Some(machine) = matches.first() {
                            record.arguments["member"] = Value::String(machine.clone());
                        }
                    }
                }
                crate::RESET => {
                    if let (Some(instance), Some(member)) =
                        (record.text("instance"), record.text("member"))
                        && let Some((_, name)) = member.split_once('/')
                    {
                        record.arguments["member"] = Value::String(format!("{instance}/{name}"));
                    }
                }
                _ => {}
            }
            ledger.push(record);
        }
        Ok(ledger)
    }

    /// The ledger of `records`, each sorted to its capability, in the order accepted.
    pub fn of(records: impl IntoIterator<Item = Record>) -> Self {
        let mut ledger = Ledger::default();
        for record in records {
            ledger.push(record);
        }
        ledger
    }

    fn push(&mut self, record: Record) {
        match record.capability.as_str() {
            crate::FILL => self.fills.push(record),
            crate::BORROW => self.borrows.push(record),
            crate::RETURN => self.returns.push(record),
            crate::RESET => self.resets.push(record),
            _ => {}
        }
    }

    /// Every member the pool's succeeded fills made, in the order made; a machine named by
    /// two fills is the newest one's.
    pub fn members(&self, pool: &str) -> Vec<Member> {
        let mut members: Vec<Member> = Vec::new();
        for fill in self.fills.iter().filter(|f| f.succeeded()) {
            let Some(ended) = &fill.ended else { continue };
            let made = ended
                .output
                .get("fill")
                .and_then(|f| f.get("members"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| serde_json::from_value::<Member>(m.clone()).ok())
                .filter(|m| m.pool == pool);
            for member in made {
                members.retain(|m| m.machine != member.machine);
                members.push(member);
            }
        }
        members
    }

    /// The member `machine` of `pool`, if a fill made it. Accepts either the qualified
    /// `<instance>/<name>` or a bare `<name>` that names just one member.
    pub fn member(&self, pool: &str, machine: &str) -> Option<Member> {
        let mut matches = self
            .members(pool)
            .into_iter()
            .filter(|m| m.matches(machine));
        let member = matches.next()?;
        matches.next().is_none().then_some(member)
    }

    /// The newest borrow of `member` that lent it, leaving out `except`.
    fn newest(&self, member: &Member, except: Option<&str>) -> Option<&Record> {
        self.borrows
            .iter()
            .filter(|b| Some(b.id.as_str()) != except)
            .filter(|b| b.text("pool") == Some(member.pool.as_str()))
            .filter(|b| b.text("member").is_some_and(|m| member.matches(m)))
            .rfind(|b| b.lent())
    }

    /// The newest reset that follows `borrow`.
    fn reset_of(&self, borrow: &str) -> Option<&Record> {
        self.resets
            .iter()
            .rfind(|r| r.text("borrow") == Some(borrow))
    }

    /// Where `member` stands, leaving out the borrow `except`: a borrow reads the member
    /// as the Operations other than itself leave it.
    pub fn at(&self, member: &Member, except: Option<&str>) -> MemberAt {
        let Some(borrow) = self.newest(member, except) else {
            return MemberAt::Free;
        };
        if borrow.ended.is_none() {
            return MemberAt::Leased {
                borrow: borrow.id.clone(),
                run: borrow.principal.clone(),
                since: borrow.accepted_at,
            };
        }
        match self.reset_of(&borrow.id) {
            Some(reset) => match &reset.ended {
                Some(ended) if ended.state == TerminalKind::Succeeded => MemberAt::Free,
                Some(ended) => MemberAt::Broken {
                    borrow: borrow.id.clone(),
                    reset: reset.id.clone(),
                    reason: ended
                        .reason
                        .clone()
                        .unwrap_or_else(|| ended.state.as_str().to_owned()),
                },
                None => MemberAt::Resetting {
                    borrow: borrow.id.clone(),
                    run: borrow.principal.clone(),
                    reset: Some(reset.id.clone()),
                },
            },
            None => MemberAt::Resetting {
                borrow: borrow.id.clone(),
                run: borrow.principal.clone(),
                reset: None,
            },
        }
    }

    /// The succeeded return of `borrow`, if one was made.
    pub fn returned(&self, borrow: &str) -> Option<&Record> {
        self.returns
            .iter()
            .find(|r| r.text("borrow") == Some(borrow) && r.succeeded())
    }

    /// How many resets of `member` succeeded.
    fn resets_of(&self, member: &Member) -> usize {
        self.resets
            .iter()
            .filter(|r| {
                r.text("pool").is_none_or(|p| p == member.pool.as_str())
                    && r.text("instance").is_none_or(|id| id == member.instance)
                    && r.text("member").is_some_and(|m| member.matches(m))
                    && r.succeeded()
            })
            .count()
    }

    /// The View's rows for every configured pool, a row per pool and a row per member, and
    /// the resets due: each member resetting with no reset submitted yet.
    pub fn rows(&self, pools: &Pools) -> (Vec<Value>, Vec<ResetDue>) {
        let mut rows = Vec::new();
        let mut due = Vec::new();
        for pool in pools.iter() {
            let members = self.members(&pool.name);
            let mut counts = Map::new();
            for word in ["free", "leased", "resetting", "broken"] {
                counts.insert(word.into(), json!(0));
            }
            for member in &members {
                let at = self.at(member, None);
                if let MemberAt::Resetting {
                    borrow,
                    run,
                    reset: None,
                } = &at
                {
                    due.push(ResetDue {
                        pool: pool.name.clone(),
                        member: member.machine.clone(),
                        instance: member.instance.clone(),
                        checkpoint: member.checkpoint.clone(),
                        borrow: borrow.clone(),
                        run: run.clone(),
                    });
                }
                // Finish any outstanding reset on the recorded instance even
                // after reassignment, but never offer its members in the new pool.
                if member.instance == pool.instance {
                    if let Some(n) = counts.get_mut(at.word()) {
                        *n = json!(n.as_u64().unwrap_or(0) + 1);
                    }
                    rows.push(member_row(member, &at, self.resets_of(member)));
                }
            }
            let current = members
                .iter()
                .filter(|m| m.instance == pool.instance)
                .count();
            rows.push(pool_row(pool, current, counts));
        }
        (rows, due)
    }
}

fn pool_row(pool: &Pool, members: usize, counts: Map<String, Value>) -> Value {
    let mut row = json!({
        "key": format!("pool:{}", pool.name),
        "kind": "pool",
        "pool": pool.name,
        "instance": pool.instance,
        "source": pool.source,
        "size": pool.size,
        "members": members,
    });
    if let Some(checkpoint) = &pool.checkpoint {
        row["checkpoint"] = json!(checkpoint);
    }
    for (word, n) in counts {
        row[word] = n;
    }
    row
}

fn member_row(member: &Member, at: &MemberAt, resets: usize) -> Value {
    let mut row = json!({
        "key": format!("member:{}/{}", member.pool, member.machine),
        "kind": "member",
        "pool": member.pool,
        "machine": member.machine,
        "instance": member.instance,
        "checkpoint": member.checkpoint,
        "state": at.word(),
        "resets": resets,
    });
    match at {
        MemberAt::Free => {}
        MemberAt::Leased { borrow, run, since } => {
            row["borrow"] = json!(borrow);
            row["run"] = json!(run);
            row["since"] = json!(since);
        }
        MemberAt::Resetting { borrow, run, reset } => {
            row["borrow"] = json!(borrow);
            row["run"] = json!(run);
            if let Some(reset) = reset {
                row["reset"] = json!(reset);
            }
        }
        MemberAt::Broken {
            borrow,
            reset,
            reason,
        } => {
            row["borrow"] = json!(borrow);
            row["reset"] = json!(reset);
            row["reason"] = json!(reason);
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> Timestamp {
        "2026-11-14T09:00:00Z".parse().expect("an instant")
    }

    fn record(
        id: &str,
        capability: &str,
        arguments: Value,
        ended: Option<(TerminalKind, Option<&str>, Value)>,
    ) -> Record {
        Record {
            id: id.into(),
            capability: capability.into(),
            principal: "agent:claude/run-1".into(),
            arguments,
            accepted_at: at(),
            ended: ended.map(|(state, reason, output)| Ended {
                state,
                reason: reason.map(str::to_owned),
                output: output.as_object().cloned().unwrap_or_default(),
            }),
        }
    }

    fn filled() -> Record {
        record(
            "op_fill",
            crate::FILL,
            json!({"pool": "eval"}),
            Some((
                TerminalKind::Succeeded,
                None,
                json!({"fill": {"members": [
                    {"pool": "eval", "machine": "docker/eval-1", "instance": "docker", "checkpoint": "op_seal1"},
                    {"pool": "eval", "machine": "docker/eval-2", "instance": "docker", "checkpoint": "op_seal2"}
                ]}}),
            )),
        )
    }

    fn borrow(id: &str, member: &str, ended: Option<(TerminalKind, Option<&str>)>) -> Record {
        record(
            id,
            crate::BORROW,
            json!({"pool": "eval", "member": member}),
            ended.map(|(s, r)| (s, r, json!({}))),
        )
    }

    fn reset(id: &str, borrow: &str, ended: Option<TerminalKind>) -> Record {
        record(
            id,
            crate::RESET,
            json!({"pool": "eval", "member": "docker/eval-1", "borrow": borrow}),
            ended.map(|s| {
                (
                    s,
                    (s != TerminalKind::Succeeded).then_some("SW_X"),
                    json!({}),
                )
            }),
        )
    }

    #[test]
    fn a_member_is_free_leased_resetting_free_again_or_broken() {
        let mut ledger = Ledger::of([filled()]);
        let one = ledger.member("eval", "docker/eval-1").expect("a member");
        assert_eq!(one.checkpoint, "op_seal1");
        assert_eq!(ledger.at(&one, None), MemberAt::Free);

        ledger.borrows.push(borrow("op_b1", "docker/eval-1", None));
        assert_eq!(ledger.at(&one, None).word(), "leased");
        assert_eq!(
            ledger.at(&one, Some("op_b1")),
            MemberAt::Free,
            "a borrow reads past itself"
        );

        ledger.borrows[0] = borrow(
            "op_b1",
            "docker/eval-1",
            Some((TerminalKind::Failed, Some("SW_OPERATION_ABANDONED"))),
        );
        assert_eq!(
            ledger.at(&one, None).word(),
            "resetting",
            "an abandoned borrow lent the member"
        );
        let (_, due) = ledger.rows(&pools());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].borrow, "op_b1");
        assert_eq!(due[0].checkpoint, "op_seal1");

        ledger.resets.push(reset("op_r1", "op_b1", None));
        assert_eq!(ledger.at(&one, None).word(), "resetting");
        assert!(
            ledger.rows(&pools()).1.is_empty(),
            "a reset in flight is not asked again"
        );

        ledger.resets[0] = reset("op_r1", "op_b1", Some(TerminalKind::Succeeded));
        assert_eq!(ledger.at(&one, None), MemberAt::Free);

        ledger.borrows.push(borrow(
            "op_b2",
            "docker/eval-1",
            Some((TerminalKind::Succeeded, None)),
        ));
        ledger
            .resets
            .push(reset("op_r2", "op_b2", Some(TerminalKind::Failed)));
        assert_eq!(ledger.at(&one, None).word(), "broken");
    }

    #[test]
    fn a_borrow_refused_before_it_lent_leaves_the_member_as_it_was() {
        let mut ledger = Ledger::of([filled()]);
        let two = ledger.member("eval", "docker/eval-2").expect("a member");
        ledger.borrows.push(borrow(
            "op_b1",
            "docker/eval-2",
            Some((TerminalKind::Failed, Some("SW_POOL_MEMBER_RESETTING"))),
        ));
        assert_eq!(ledger.at(&two, None), MemberAt::Free);
        let (rows, due) = ledger.rows(&pools());
        assert!(due.is_empty());
        let summary = rows
            .iter()
            .find(|r| r["kind"] == "pool")
            .expect("the pool's row");
        assert_eq!(summary["free"], 2);
        assert_eq!(summary["members"], 2);
    }

    #[test]
    fn a_qualified_member_borrowed_by_bare_name_is_tracked_leased_and_resets_on_return() {
        let mut ledger = Ledger::of([filled()]);
        let one = ledger
            .member("eval", "eval-1")
            .expect("lookup by bare name");
        assert_eq!(one.machine, "docker/eval-1");
        assert!(one.matches("docker/eval-1"));
        assert!(one.matches("eval-1"));
        assert!(
            !one.matches("fake/eval-1"),
            "another qualifier must not match"
        );

        // Borrow by bare name `eval-1` while member is `docker/eval-1`.
        ledger.borrows.push(borrow("op_b1", "eval-1", None));
        assert_eq!(ledger.at(&one, None).word(), "leased");
        let (rows, due) = ledger.rows(&pools());
        assert!(due.is_empty());
        let row = rows
            .iter()
            .find(|r| r["machine"] == "docker/eval-1")
            .expect("member row");
        assert_eq!(row["state"], "leased");
        let summary = rows.iter().find(|r| r["kind"] == "pool").expect("pool row");
        assert_eq!(summary["leased"], 1);
        assert_eq!(summary["free"], 1);

        // Once the bare-name borrow settles, standing reports resetting and queues reset with
        // the canonical qualified machine name `docker/eval-1`.
        ledger.borrows[0] = borrow("op_b1", "eval-1", Some((TerminalKind::Succeeded, None)));
        assert_eq!(ledger.at(&one, None).word(), "resetting");
        let (_, due) = ledger.rows(&pools());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].member, "docker/eval-1");
        assert_eq!(due[0].borrow, "op_b1");

        // Completed reset transitions the member back to free and increments reset count.
        ledger
            .resets
            .push(reset("op_r1", "op_b1", Some(TerminalKind::Succeeded)));
        assert_eq!(ledger.at(&one, None), MemberAt::Free);
        let (rows, due) = ledger.rows(&pools());
        assert!(due.is_empty());
        let row = rows
            .iter()
            .find(|r| r["machine"] == "docker/eval-1")
            .expect("member row");
        assert_eq!(row["state"], "free");
        assert_eq!(row["resets"], 1);
    }

    fn made(instance: &str, prefix: &str) -> Record {
        record(
            "fill",
            crate::FILL,
            json!({"pool":"eval"}),
            Some((
                TerminalKind::Succeeded,
                None,
                json!({"fill":{"members":[{
                    "pool":"eval", "machine":format!("{prefix}/eval-1"), "instance":instance,
                    "checkpoint":format!("seal-{instance}")
                }]}}),
            )),
        )
    }

    #[test]
    fn legacy_members_keep_their_earlier_borrow_and_reset_after_reassignment() {
        let kinds = BTreeMap::from([("docker".into(), "docker".into())]);
        for selector in ["docker/eval-1", "eval-1"] {
            let history = [
                made("lane", "docker"),
                borrow("b", selector, Some((TerminalKind::Succeeded, None))),
                made("docker", "docker"),
            ];
            let ledger = Ledger::replay(history.clone(), &kinds).unwrap();
            let old = ledger.member("eval", "lane/eval-1").unwrap();
            let new = ledger.member("eval", "docker/eval-1").unwrap();
            assert!(ledger.member("eval", "eval-1").is_none());
            assert!(matches!(ledger.at(&old, None), MemberAt::Resetting { .. }));
            assert_eq!(ledger.at(&new, None), MemberAt::Free);
            let (rows, due) = ledger.rows(&pools());
            assert_eq!(due.len(), 1);
            assert_eq!(due[0].member, "lane/eval-1");
            assert_eq!(due[0].instance, "lane");
            assert_eq!(due[0].checkpoint, "seal-lane");
            assert_eq!(rows.iter().filter(|row| row["kind"] == "member").count(), 1);
            let mut r = reset("r", "b", Some(TerminalKind::Succeeded));
            r.arguments["instance"] = json!("lane");
            let ledger = Ledger::replay(history.into_iter().chain([r]), &kinds).unwrap();
            assert_eq!(ledger.at(&old, None), MemberAt::Free);
            assert_eq!(ledger.resets_of(&old), 1);
            assert_eq!(ledger.resets_of(&new), 0);
        }
        let ambiguous = [
            made("a", "docker"),
            made("b", "docker"),
            borrow("b", "docker/eval-1", None),
        ];
        assert!(matches!(
            Ledger::replay(ambiguous, &kinds),
            Err(crate::PoolFailure::NotAMember { .. })
        ));
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(1000))]
        #[test]
        fn pool_member_scope_and_history_follow_the_recorded_instance(
            id in "lane-[a-z]{1,6}", kind in "kind-[a-z]{1,6}",
            exact in proptest::bool::ANY, removed in proptest::bool::ANY,
            legacy in proptest::bool::ANY, choice in 0u8..5
        ) {
            let mut pool = pools().get("eval").unwrap().clone();
            pool.instance = id.clone();
            let mut kinds = BTreeMap::from([(id.clone(), kind.clone()), ("sibling".into(), kind.clone())]);
            if exact { kinds.insert(kind.clone(), "other".into()); }
            let family = std::sync::Arc::new(crate::Family {
                pools: Pools::new(vec![pool.clone()], &|_| true).unwrap(),
                kinds: kinds.clone(),
                slot: Default::default(),
            });
            let expected = format!("{id}/eval-1");
            let alias = format!("{kind}/eval-1");
            let (input, owner) = match choice {
                0 => ("eval-1", id.as_str()),
                1 => (expected.as_str(), id.as_str()),
                2 => (alias.as_str(), if exact { kind.as_str() } else { id.as_str() }),
                3 => ("sibling/eval-1", "sibling"),
                _ => ("unknown/eval-1", "unknown"),
            };
            let scope = (family.borrow_scope().0)(&json!({"pool":"eval","member":input}), &sw_kernel::AsWritten);
            proptest::prop_assert_eq!(scope, Some(format!("{owner}/eval-1")));
            proptest::prop_assert_eq!(family.member_name(&pool, input), format!("{owner}/eval-1"));

            // This later configuration must not change who held the earlier loan.
            if removed { kinds.remove(&id); }
            let source = if legacy { &kind } else { &id };
            let selector = if choice == 0 { "eval-1".to_owned() } else { format!("{source}/eval-1") };
            let ledger = Ledger::replay([
                made(&id, source), borrow("held", &selector, None), made("sibling", "sibling")
            ], &kinds).unwrap();
            let earlier = ledger.member("eval", &expected).unwrap();
            let sibling = ledger.member("eval", "sibling/eval-1").unwrap();
            proptest::prop_assert_eq!(ledger.at(&earlier, None).word(), "leased");
            proptest::prop_assert_eq!(ledger.at(&sibling, None).word(), "free");
        }
    }

    fn pools() -> Pools {
        Pools::new(
            vec![Pool {
                name: "eval".into(),
                instance: "docker".into(),
                source: "docker/seed".into(),
                checkpoint: None,
                size: 2,
            }],
            &|_| true,
        )
        .expect("the pools")
    }
}
