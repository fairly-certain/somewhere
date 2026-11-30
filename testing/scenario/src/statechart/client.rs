//! ClientIntent's rules, over the model clients' ledger and every daemon's journals.

use super::*;

fn posts<'a>(input: &'a Input<'_>) -> &'a [Post] {
    input.clients.map_or(&[], |c| c.posts.as_slice())
}

fn records<'a>(input: &'a Input<'_>) -> &'a [Record] {
    input.clients.map_or(&[], |c| c.records.as_slice())
}

/// The root Operations under `(principal, key)` in each log.
fn roots<'a>(
    journals: &'a [Journals<'a>],
    principal: &Principal,
    key: &IntentKey,
) -> Vec<(&'a str, OperationId)> {
    let mut out = Vec::new();
    for js in journals {
        for j in js.iter() {
            let root = j.intent().is_some_and(|i| i.parent.is_none());
            let same = j
                .accepted()
                .is_some_and(|a| &a.principal == principal && &a.key == key);
            if root && same {
                out.push((js.daemon, j.id));
            }
        }
    }
    out
}

/// `PersistBeforePost`: a client posts only a root Intent it persisted first.
pub(super) fn persist_before_post(input: &Input<'_>, v: &mut Out<'_>) {
    for p in posts(input) {
        v.saw();
        if p.authority.is_some() {
            continue;
        }
        v.fail(
            &p.daemon,
            None,
            None,
            format!("{} posted {} before persisting it", p.client, p.key),
        );
    }
}

/// `PostToRecordedDaemon`: a post goes to the authority the client persisted.
pub(super) fn post_to_recorded_daemon(input: &Input<'_>, v: &mut Out<'_>) {
    for p in posts(input) {
        v.saw();
        if p.authority.as_ref().is_some_and(|a| a != &p.daemon) {
            v.fail(
                &p.daemon,
                None,
                None,
                format!(
                    "{} posted {} to {}, not its authority {:?}",
                    p.client, p.key, p.daemon, p.authority
                ),
            );
        }
    }
}

/// `ReconcileNeverPosts`: looking up, reporting state and restarting never post: every
/// post comes from a submission or an explicit retry.
pub(super) fn reconcile_never_posts(input: &Input<'_>, v: &mut Out<'_>) {
    for p in posts(input) {
        v.saw();
        if p.cause != Cause::Unasked {
            continue;
        }
        v.fail(
            &p.daemon,
            None,
            None,
            format!(
                "{}'s {} reached {} outside a submission or retry",
                p.client, p.key, p.daemon
            ),
        );
    }
}

/// `DraftNeverSentByReconcile`: an unsent draft is never sent: no post carries a key
/// the client holds only as a draft, and no daemon holds an Operation for one.
pub(super) fn draft_never_sent(input: &Input<'_>, v: &mut Out<'_>) {
    for p in posts(input) {
        v.saw();
        if p.draft {
            v.fail(
                &p.daemon,
                None,
                None,
                format!("{} sent its draft {}", p.client, p.key),
            );
        }
    }
    let Some(clients) = input.clients else { return };
    let journals = all(input);
    for (principal, key) in &clients.drafts {
        v.saw();
        for (daemon, op) in roots(&journals, principal, key) {
            v.fail(
                daemon,
                Some(op),
                None,
                format!("the draft {key} was accepted"),
            );
        }
    }
}

/// `OneOperationForSameKey`: one root key from one principal is at most one Operation,
/// across every daemon.
pub(super) fn one_operation_for_same_key(input: &Input<'_>, v: &mut Out<'_>) {
    let journals = all(input);
    let mut seen: BTreeMap<(String, String), (String, OperationId)> = BTreeMap::new();
    for js in &journals {
        for j in js.iter() {
            if j.intent().is_none_or(|i| i.parent.is_some()) {
                continue;
            }
            let Some(a) = j.accepted() else { continue };
            v.saw();
            let identity = (a.principal.to_string(), a.key.to_string());
            if let Some((daemon, other)) = seen.get(&identity) {
                v.fail(
                    js.daemon,
                    Some(j.id),
                    j.entries.first().map(|(_, e)| e.seq),
                    format!("{} from {} is also {other} on {daemon}", a.key, a.principal),
                );
            } else {
                seen.insert(identity, (js.daemon.to_owned(), j.id));
            }
        }
    }
}

/// `AcceptanceNamesOperation`: an Operation a client heard of is the one its authority
/// accepted under the client's key.
pub(super) fn acceptance_names_operation(input: &Input<'_>, v: &mut Out<'_>) {
    let journals = all(input);
    for r in records(input) {
        let Some(op) = r.operation else { continue };
        let Some(js) = journals.iter().find(|js| js.daemon == r.authority) else {
            continue;
        };
        if js.unreadable.contains(&op) {
            continue;
        }
        v.saw();
        let names = js.get(op).is_some_and(|j| {
            j.intent().is_some_and(|i| i.parent.is_none())
                && j.accepted()
                    .is_some_and(|a| a.key == r.key && a.principal == r.principal)
        });
        if !names {
            v.fail(
                &r.authority,
                Some(op),
                None,
                format!(
                    "{} heard {op} for {}, which its authority did not accept under it",
                    r.client, r.key
                ),
            );
        }
    }
}

/// `AbsenceNeedsCurrentReceipt`: a post makes a new Operation only while its receipt is
/// current: never at or after its expiry.
pub(super) fn absence_needs_current_receipt(input: &Input<'_>, v: &mut Out<'_>) {
    for p in posts(input) {
        if matches!(p.answer, Answer::New(_)) {
            v.saw();
        }
        if let Answer::New(op) = p.answer
            && p.expires.is_some_and(|expires| p.at >= expires)
        {
            v.fail(
                &p.daemon,
                Some(op),
                None,
                format!(
                    "{}'s {} made {op} after its receipt expired",
                    p.client, p.key
                ),
            );
        }
    }
}

/// `UnknownIsNotRefused`: a client that must reconcile got there because its receipt
/// expired, and it keeps the Intent as unknown, never as refused.
pub(super) fn unknown_is_not_refused(input: &Input<'_>, v: &mut Out<'_>) {
    for r in records(input).iter().filter(|r| r.reconcile) {
        v.saw();
        let expired = posts(input).iter().any(|p| {
            p.client == r.client
                && p.key == r.key
                && matches!(&p.answer, Answer::Refused(reason) if reason == sw_kernel::reason::SW_INTENT_EXPIRED.as_str())
                && p.expires.is_some_and(|e| p.at >= e)
        });
        if !expired {
            v.fail(
                &r.authority,
                r.operation,
                None,
                format!(
                    "{} must reconcile {} with no expired receipt behind it",
                    r.client, r.key
                ),
            );
        }
    }
}

/// `OtherDaemonReceivesNoPost`: no daemon but a client's authority holds the client's
/// root key.
pub(super) fn other_daemon_receives_no_post(input: &Input<'_>, v: &mut Out<'_>) {
    let journals = all(input);
    for r in records(input) {
        v.saw();
        for (daemon, op) in roots(&journals, &r.principal, &r.key) {
            if daemon != r.authority {
                v.fail(
                    daemon,
                    Some(op),
                    None,
                    format!(
                        "{} holds {}'s {}, whose authority is {}",
                        daemon, r.client, r.key, r.authority
                    ),
                );
            }
        }
    }
}

/// `BoundedExplicitRetry`: a client submits a key once and retries it after a kill at
/// most once; every other post of it is an explicit retry.
pub(super) fn bounded_explicit_retry(input: &Input<'_>, v: &mut Out<'_>) {
    let mut counts: BTreeMap<(&str, &str), (usize, usize)> = BTreeMap::new();
    for p in posts(input) {
        let c = counts.entry((&p.client, p.key.as_str())).or_default();
        match p.cause {
            Cause::Submit => c.0 += 1,
            Cause::SubmitRetry => c.1 += 1,
            Cause::Retry | Cause::Unasked => {}
        }
    }
    for ((client, key), (submits, retries)) in counts {
        v.saw();
        if submits > 1 || retries > submits {
            v.fail(
                "",
                None,
                None,
                format!("{client} submitted {key} {submits} times and retried it {retries} times after kills"),
            );
        }
    }
}
