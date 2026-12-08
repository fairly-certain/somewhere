//! OperationFlow's rules, over every Operation of every journal.

use super::*;

/// `AuthorityBeforeEffects`: an effect begins only after the Decision allowed it, with
/// the tuple pinned at acceptance or by the answer that allowed an ask.
pub(super) fn authority_before_effects(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let mut allowed = false;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Accepted(a) if !a.pinned.is_empty() => allowed = true,
                    Body::Admitted(Admitted::Answer {
                        reply,
                        pinned: Some(_),
                        ..
                    }) if allows(*reply) => allowed = true,
                    Body::EffectBegun(_) => {
                        v.saw();
                        if !allowed {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!(
                                    "{} began an effect before any Decision allowed it",
                                    j.capability()
                                ),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `IntentBeforeEffects`: the Intent is recorded before any effect begins.
pub(super) fn intent_before_effects(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let mut intent = false;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Intent(_) => intent = true,
                    Body::EffectBegun(_) => {
                        v.saw();
                        if !intent {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                "an effect began before the intent entry",
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `RunningHoldsLease`: a running effect holds the Leases it declares, under its
/// Decision and Intent: it never begins while the Operation waits on a held Lease, or
/// after it settled and released its Leases, unless a person's resolution reopened it and
/// it took them again.
pub(super) fn running_holds_lease(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let (mut waiting, mut settled) = (None, false);
            let (mut allowed, mut intent) = (false, false);
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Accepted(a) if !a.pinned.is_empty() => allowed = true,
                    Body::Intent(_) => intent = true,
                    Body::Admitted(Admitted::Wait { subjects, .. }) => {
                        if let Some(lease) = subjects.iter().find_map(|s| match s {
                            WaitSubject::LeaseReleased(l) => Some(*l),
                            _ => None,
                        }) {
                            waiting = Some(lease);
                        }
                    }
                    Body::Admitted(Admitted::Acquire { .. }) => {
                        waiting = None;
                        settled = false;
                    }
                    Body::Admitted(Admitted::Answer {
                        leases,
                        reply,
                        pinned,
                        ..
                    }) => {
                        if !leases.is_empty() {
                            waiting = None;
                        }
                        if pinned.is_some() && allows(*reply) {
                            allowed = true;
                        }
                    }
                    Body::Settled(_) => settled = true,
                    Body::EffectBegun(_) => {
                        v.saw();
                        if !allowed || !intent {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!("an effect ran with Decision allowed {allowed} and Intent recorded {intent}"),
                            );
                        }
                        if let Some(lease) = waiting {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!(
                                    "an effect began while it waited for {lease} to be released"
                                ),
                            );
                        }
                        if settled {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                "an effect began after the Operation settled and released its Leases",
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `AsksBlockEffects`: while a Decision's ask waits for its answer, no effect begins.
pub(super) fn asks_block_effects(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let mut open: Option<WaitSubject> = None;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Admitted(Admitted::Wait {
                        subjects,
                        ask: Some(_),
                        ..
                    }) => {
                        v.saw();
                        open = subjects
                            .iter()
                            .find(|s| matches!(s, WaitSubject::Attempt(..)))
                            .cloned();
                    }
                    Body::Admitted(a) => {
                        if a.satisfies().is_some() && a.satisfies() == open.as_ref() {
                            open = None;
                        }
                    }
                    Body::Result(_) => open = None,
                    Body::EffectBegun(_) => {
                        if let Some(subject) = &open {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!("an effect began while the ask {subject} was unanswered"),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `PublicationHasResult`: a publication and a settlement each follow a result with its
/// terminal state.
pub(super) fn publication_has_result(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let mut result = false;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Result(_) => result = true,
                    Body::Published(_) | Body::Settled(_) => {
                        v.saw();
                        if !result {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!("{} before any result", e.kind()),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `SettledReleasesLease`: settling releases every Lease the Operation took: at
/// acceptance, by an answer that allowed it, or once a held Lease was released. An
/// Operation whose outcome is unknown keeps what it holds (F192): `UnknownKeepsLease`.
pub(super) fn settled_releases_lease(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let effect = j.intent().map(|i| i.effect);
            let mut unknown = false;
            let mut held = BTreeSet::new();
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Intent(i) => held.extend(i.leases.iter().copied()),
                    Body::Admitted(Admitted::Answer { leases, .. })
                    | Body::Admitted(Admitted::Acquire { leases, .. }) => {
                        held.extend(leases.iter().copied());
                    }
                    Body::Result(r) => unknown = effect.is_some_and(|c| r.outcome_unknown_of(c)),
                    Body::Settled(s) => {
                        v.saw();
                        for lease in &s.leases_released {
                            held.remove(lease);
                        }
                        if !held.is_empty() && !unknown {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!("settled holding {held:?}"),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `UnknownKeepsLease`: an Operation whose outcome is unknown keeps what it holds until a
/// person resolves it (F192): its settlement releases no Lease it took under no owner. One
/// taken under an owner is a sub-Lease, which goes, while the owner keeps the resource.
pub(super) fn unknown_keeps_lease(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let effect = j.intent().map(|i| i.effect);
            let mut unknown = false;
            let mut own = BTreeSet::new();
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Intent(i) if i.owner.is_none() => own.extend(i.leases.iter().copied()),
                    Body::Admitted(Admitted::Answer {
                        leases,
                        owner: None,
                        ..
                    })
                    | Body::Admitted(Admitted::Acquire {
                        leases,
                        owner: None,
                        ..
                    }) => own.extend(leases.iter().copied()),
                    Body::Result(r) => unknown = effect.is_some_and(|c| r.outcome_unknown_of(c)),
                    Body::Settled(s) => {
                        v.saw();
                        let released: Vec<_> = s
                            .leases_released
                            .iter()
                            .filter(|l| own.contains(*l))
                            .collect();
                        if unknown && !released.is_empty() {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!(
                                    "settled with its outcome unknown releasing {released:?}, which only a person's resolve releases"
                                ),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `ParentWaitsForChild`: a parent settles only after every child it dispatched to
/// this authority settled, except a background child, which outlives its parent by
/// declaration.
pub(super) fn parent_waits_for_child(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let Some(settled) = j.settled() else { continue };
            for child in j.children() {
                let Some(id) = child.id else { continue };
                if child.background {
                    continue;
                }
                let Some(cj) = journals.get(id) else { continue };
                v.saw();
                let before = cj.settled().is_some_and(|s| s.seq < settled.seq);
                if !before {
                    v.fail(
                        journals.daemon,
                        Some(j.id),
                        Some(settled.seq),
                        format!("settled before its child {id} ({})", child.capability),
                    );
                }
            }
        }
    }
}

/// `RetryBound`: no run resumes past the restart limit the capability declares (the
/// model's limit is one).
pub(super) fn retry_bound(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            let Some(intent) = j.intent() else { continue };
            let limit = intent.restart_limit.unwrap_or_default().get();
            for (_, e) in &j.entries {
                let restart = match &e.body {
                    Body::EffectBegun(b) => b.restart.get(),
                    Body::Admitted(Admitted::Resume { restart }) => restart.get(),
                    _ => continue,
                };
                v.saw();
                if restart > u32::from(limit) {
                    v.fail(
                        journals.daemon,
                        Some(j.id),
                        Some(e.seq),
                        format!("resumed {restart} times past its restart limit {limit}"),
                    );
                }
            }
        }
    }
}

/// `ReconcilableOutcomeStands`: a reconcilable write is never interrupted, and a cancel
/// never ends it while its effect may still land (the kernel's `must_reconcile`): once it
/// began an effect, it ends `cancelled` only when its last run was answered `absent`, with
/// nothing of it in flight. Its last run is the last `effect_begun`, `resume` or receipt
/// before the result; an open run, an open lookup, a pending answer, or any other answer
/// (which settles the write by what it says) breaks the rule. The model's cancel while it
/// waits on its child is the same case: no effect of its own is open.
pub(super) fn reconcilable_outcome_stands(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            if j.intent()
                .is_none_or(|i| i.effect != EffectClass::ReconcilableWrite)
            {
                continue;
            }
            let mut begun = false;
            // Whether the last run or lookup was answered absent, closing it.
            let mut closed = true;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::EffectBegun(_) | Body::Admitted(Admitted::Resume { .. }) => {
                        begun |= matches!(e.body, Body::EffectBegun(_));
                        closed = false;
                    }
                    Body::Receipt(r) => {
                        closed = r.disposition == Some(sw_kernel::DispositionKind::Absent);
                    }
                    Body::Result(r) if begun => {
                        v.saw();
                        if r.state == TerminalKind::Cancelled && !closed {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                format!(
                                    "{}, a reconcilable write, ended cancelled while its effect could still land",
                                    j.capability()
                                ),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// `KnownEffectClass`: every Operation's intent names one of the four effect classes,
/// and its journal folds into a record that runs under it. The class is an enum the
/// entry decodes into, so an unknown one leaves the entry unreadable; an Operation with
/// no intent, or entries out of the journal's order, is the failure left to see.
pub(super) fn known_effect_class(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            v.saw();
            let known = j.intent().is_some_and(|i| {
                matches!(
                    i.effect,
                    EffectClass::RepeatableRead
                        | EffectClass::IdempotentWrite
                        | EffectClass::ReconcilableWrite
                        | EffectClass::NonReplayable
                )
            });
            if !known {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    j.entries.first().map(|(_, e)| e.seq),
                    "no intent entry names its effect class",
                );
            } else if j.record.is_none() {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    j.entries.first().map(|(_, e)| e.seq),
                    "its journal does not fold into a record",
                );
            }
        }
    }
}

/// `TimedOutReadNeverRecovers`: a repeatable read whose attempt timed out
/// (`SW_EFFECT_TIMEOUT`) records `failed` directly and never enters restart recovery
/// (no `effect_begun` or `resume` follows without an intervening `next_read` schedule).
pub(super) fn timed_out_read_never_recovers(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            if j.intent()
                .is_none_or(|i| i.effect != EffectClass::RepeatableRead)
            {
                continue;
            }
            let mut timed_out_open = false;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Result(r) => {
                        v.saw();
                        let is_timeout = r
                            .error
                            .as_ref()
                            .is_some_and(|err| err.reason == sw_kernel::reason::SW_EFFECT_TIMEOUT);
                        if is_timeout {
                            if r.state != TerminalKind::Failed {
                                v.fail(
                                    journals.daemon,
                                    Some(j.id),
                                    Some(e.seq),
                                    format!(
                                        "{}, a repeatable read, timed out as {:?} instead of failed",
                                        j.capability(),
                                        r.state
                                    ),
                                );
                            }
                            timed_out_open = true;
                        }
                    }
                    Body::Admitted(Admitted::NextRead { .. }) => {
                        timed_out_open = false;
                    }
                    Body::EffectBegun(_) | Body::Admitted(Admitted::Resume { .. })
                        if timed_out_open =>
                    {
                        v.fail(
                            journals.daemon,
                            Some(j.id),
                            Some(e.seq),
                            format!(
                                "{}, a repeatable read, entered recovery after timing out",
                                j.capability()
                            ),
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}
