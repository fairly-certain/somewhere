//! Every Forge reason the kernel writes, once. A reason is for support and logs, never for
//! display; the contract's [`Code`](crate::Code) is what a client matches on.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};

/// A Forge reason such as `SW_ENTRY_UNKNOWN`. The kernel's own are the constants below;
/// a provider or family names its own, and a reason read back from the journal keeps its
/// text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Reason(Cow<'static, str>);

impl Reason {
    /// A reason written in code.
    pub const fn new(reason: &'static str) -> Self {
        Self(Cow::Borrowed(reason))
    }

    /// A reason read back from a record.
    pub fn read(reason: String) -> Self {
        Self(Cow::Owned(reason))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Each reason with the next action a refusal or failure of that reason names when the site
/// that raised it named none (crate::next): a reason cannot be added without one.
macro_rules! reasons {
    ($($(#[$doc:meta])* $name:ident => $next:literal),* $(,)?) => {
        $(
            $(#[$doc])*
            pub const $name: Reason = Reason::new(stringify!($name));
        )*
        /// Every reason the kernel writes, for the test that lists them.
        pub const ALL: &[Reason] = &[$($name),*];
        /// The next action of every reason the kernel writes.
        pub const HINTS: &[crate::next::Hint] = &[$(crate::next::hint(stringify!($name), $next)),*];
    };
}

reasons! {
    /// A bundle names a capability this build or another loaded bundle registers.
    SW_BUNDLE_COLLISION => "Read the modules View for the bundle that registers it, and stop that module with kernel.module.stop.v1 before loading this one.",
    /// An upgrade changes a kept capability's input schema.
    SW_BUNDLE_SCHEMA_INCOMPATIBLE => "Register the changed schema under a new capability version, or remove the old module with kernel.module.uninstall.v1 first; the modules View shows what is loaded.",
    /// A module's start named a Generation this build does not offer.
    SW_BUNDLE_UNKNOWN => "Read the modules View for the Generations this build offers, and start one of them with kernel.module.start.v1.",
    /// An Operation in flight needs a module's handler, so the module cannot go.
    SW_MODULE_RETAINED => "Read the generations View for the Operations that still need it; drain the module with kernel.module.drain.v1 and remove it once they settle.",
    /// A draining module admits nothing new.
    SW_MODULE_DRAINING => "Read the modules View; start the module again with kernel.module.start.v1 once it has drained.",
    /// A stopped module admits nothing.
    SW_MODULE_STOPPED => "Start the module with kernel.module.start.v1, then retry the same call with the same key.",
    /// A failed module admits nothing.
    SW_MODULE_FAILED => "Read the modules View for why it failed, then start it again with kernel.module.start.v1.",
    /// A module whose host holds something is starting again after a restart.
    SW_MODULE_STARTING => "Retry the same call with the same key once the modules View shows the module ready.",
    /// A lifecycle change the module's state does not allow.
    SW_MODULE_STATE => "Read the modules View for the module's state and the lifecycle change it allows now.",
    /// No bundle of that ID is compiled in or installed.
    SW_MODULE_UNKNOWN => "Read the modules View for the bundles compiled in or installed beside config.toml.",
    /// A start whose required capability is not ready.
    SW_MODULE_DEPENDENCY_MISSING => "Start the module that provides it first with kernel.module.start.v1; the modules View names it.",
    /// An entry of a kind, or an admitted Intent of a kind, this build does not know.
    SW_ENTRY_UNKNOWN => "Read the daemon View for this build: the store was written by a newer one, which sw daemon install puts in place.",
    /// An entry's payload is over the 4 KiB limit; larger data is an artifact reference.
    SW_ENTRY_TOO_LARGE => "Name large data by its ev_ reference instead of inline, and send the call again; sw://views/registry?capability=<capability> describes each argument.",
    /// An Operation's entries are not in the journal's order.
    SW_JOURNAL_ORDER => "Read sw://views/operation?operation=<op_ID> and the daemon View, which names the log to report this from.",
    /// An Intent key that is empty or over 128 characters.
    SW_INTENT_KEY => "Send the call again with a key of 1 to 128 characters; sw://views/registry?capability=<capability> shows an example call.",
    /// The same parent and key with a different payload, as the fixtures name it.
    SW_INTENT_PAYLOAD_MISMATCH => "A key names one call: read what it ran in sw://views/operation?operation=<op_ID>, or send these arguments under a new key.",
    /// An Intent whose receipt has expired at this authority: it is not a new Intent.
    SW_INTENT_EXPIRED => "Do not resend it: read sw://views/operation?operation=<op_ID> for the Operation its first answer named, or the target's View, and act on what it shows.",
    /// A pinned Generation no longer holds, as the fixtures name it.
    SW_PRECONDITION_GENERATION => "Read the View the Generation came from again, or sw://views/registry?capability=<capability> for the current schema, and send the call again under a new key.",
    /// A capability no registration names.
    SW_CAPABILITY_UNKNOWN => "Read the registry View, with terms= to search it, for the capabilities this daemon serves.",
    /// Arguments the capability's input schema refuses.
    SW_ARGUMENTS_INVALID => "Read sw://views/registry?capability=<capability> for the arguments it takes and an example, then call it again.",
    /// The Decision denied the question, or nothing allowed it.
    SW_DECISION_DENIED => "Nothing ran. Read the decisions View; ask the person the run acts for to do it, or to widen the run's ceiling with sw agent grant.",
    /// Upstream access to the source document or a derived artifact's source was revoked.
    SW_ACCESS_REVOKED => "Nothing returned. Read the decisions View for the revocation and restore access at the upstream source before reading it again.",
    /// A question outside the delegation's ceiling.
    SW_DECISION_CEILING => "Nothing ran. Ask the person the run acts for to do it, or to grant a wider ceiling with sw agent grant.",
    /// A delegation past its expiry.
    SW_DELEGATION_EXPIRED => "The person it acts for grants a new one with sw agent grant.",
    /// A rule file the policy loader refuses.
    SW_POLICY_FILE => "Fix the rule file the message names, check it with sw config validate, and restart swd.",
    /// Another Operation holds the resource.
    SW_LEASE_HELD => "Read sw://views/operation?operation=<op_ID> of the holder the message names; wait for it to settle, then retry the same call with the same key.",
    /// An effect presented a fence that is no longer current.
    SW_LEASE_FENCED => "Another Operation took the resource: read sw://views/operation?operation=<op_ID> and the generations View before you send the call again under a new key.",
    /// A principal's admission bucket or a source bucket is empty.
    SW_BUDGET_EXHAUSTED => "Retry the same call with the same key after the refill time the message names; Views may still be read.",
    /// A reconcilable write's daemon was lost during each lookup of it until its restart
    /// limit: whether its effect happened is unknown, and its resource stays owned.
    SW_LOOKUP_RESTART_LIMIT => "Do not call again under a new key. Read sw://views/ownership: the row names this unknown and its next action, kernel.resource.resolve.v1 on the owner, sent with evidence of why the daemon died during the lookup.",
    /// The Operation resumed past its restart limit.
    SW_RESTART_LIMIT => "Read sw://views/operation?operation=<op_ID> for its last attempt, and note what you conclude on it with kernel.operation.note.v1.",
    /// A process loss interrupted the Operation.
    SW_PROCESS_LOSS => "The daemon restarted under it: read sw://views/operation?operation=<op_ID>, and retry the same call with the same key if the work is still wanted.",
    /// A reconcilable write whose provider could not say what happened.
    SW_OUTCOME_UNKNOWN => "Do not call again under a new key. Read sw://views/ownership: the target's row names this unknown, its age and its next action, kernel.resource.resolve.v1 on the owner, which the person sends with their evidence.",
    /// A restored daemon before a person established its exclusive ownership: it writes
    /// nothing until then.
    SW_RESTORE_UNESTABLISHED => "Nothing ran. Stop or decommission the daemon the store was copied from and revoke its access, deliver kernel.daemon.establish.v1 with that evidence to the restore Operation the message names, then send the call again with the same key.",
    /// A restore names a store this build cannot restore: missing, of another catalogue,
    /// failing its integrity check, or holding no epoch to restore from.
    SW_RESTORE_UNREADABLE => "Nothing was opened or changed. Copy the whole store, with its WAL, from a sealed checkpoint into an empty directory, and restore it with the build that wrote it or a later one, which sw daemon status names.",
    /// A live composite names a checkpoint's resource, so the capture would take it
    /// half-built between the composite's stages.
    SW_CHECKPOINT_COMPOSITE => "Nothing was captured, and the last sealed checkpoint stands. Wait for the composite the message names at sw://views/operation?operation=<op_ID>, or cancel it with kernel.operation.cancel.v1, then checkpoint with a new key.",
    /// A retire names a checkpoint that an Operation not yet settled names, or that is its
    /// machine's last seal while the machine exists.
    SW_CHECKPOINT_PINNED => "Nothing was removed. Read sw://views/operation?operation=<op_ID> for the Operation the message names and wait until it settles, or seal a newer checkpoint of the machine, then retire with a new key.",
    /// A checkpoint's boundary does not hold: its resource has no owner holding it, the
    /// checkpoint holds no sub-Lease under it, or other work the owner owns is in flight or
    /// ended unknown.
    SW_CHECKPOINT_BOUNDARY => "Nothing was captured, and the last sealed checkpoint stands. Read the Operation the message names: let it settle, or resolve its unknown outcome with kernel.resource.resolve.v1, then checkpoint again with a new key.",
    /// An owned write on a live resource this daemon never started: unaccounted work, which
    /// only an adoption may take.
    SW_RESOURCE_UNACCOUNTED => "Nothing ran. Read sw://views/ownership: the machine's row is unaccounted and its next action adopts it as it is with machine.adopt.v1; then send the call again with the same key.",
    /// An authoritative provider still answered that it cannot say when the recovery
    /// budget ran out: its class is broken, and the resource stays held.
    SW_PROVIDER_CLASS_BROKEN => "The provider broke its promise to answer: report the provider. The resource stays held; sw://views/ownership names the unknown and its resolutions.",
    /// A non-replayable effect interrupted by a process loss.
    SW_EFFECT_INTERRUPTED => "Read sw://views/operation?operation=<op_ID> and the target's View to see what happened; it is never resent, so call again under a new key only once you know.",
    /// An effect handler failed.
    SW_EFFECT_FAILED => "Read sw://views/operation?operation=<op_ID> for its journal, and note what you conclude on it with kernel.operation.note.v1.",
    /// An effect ran past its attempt timeout.
    SW_EFFECT_TIMEOUT => "Read sw://views/operation?operation=<op_ID> for the wait stage where the attempt timed out, and retry once the underlying dependency responds.",
    /// An effect's answer for an attempt that is no longer running.
    SW_EFFECT_STALE => "Read sw://views/operation?operation=<op_ID> for its current attempt.",
    /// An undo of a capability that declares no compensation.
    SW_UNDO_NO_COMPENSATION => "Its effect remains: read sw://views/operation?operation=<op_ID> for what it did, and reverse it with the capability the registry View names for that.",
    /// An Operation Intent that does not apply to the Operation's state.
    SW_OPERATION_STATE => "Read sw://views/operation?operation=<op_ID> for its state and the Intents it takes now.",
    /// An Operation no record names.
    SW_OPERATION_UNKNOWN => "Name the op_ ID a tool result names; the generations View lists the Operations in flight.",
    /// An Intent key this authority holds no Operation under, for the caller. Not proof that
    /// nothing ran when the receipt expired.
    SW_INTENT_UNKNOWN => "It is not proof that nothing ran: read the target's View, such as the machines View, before you send the call again.",
    /// A steer or queue the capability's `when_busy` refuses.
    SW_WHEN_BUSY_REJECTED => "Wait for the running Operation in sw://views/operation?operation=<op_ID>, or cancel it with kernel.operation.cancel.v1, then send the call again.",
    /// An answer for an attempt that is not the open one, as the fixtures name it.
    SW_INTENT_ATTEMPT_SUPERSEDED => "Answer the newest attempt the decisions View names with kernel.operation.answer.v1.",
    /// An Operation Intent's arguments the Operation it is delivered to cannot take.
    SW_INTENT_ARGUMENTS => "Read sw://views/registry?capability=<capability> for the arguments the Intent takes and an example.",
    /// An answer whose key is not `attempt-<n>`, the one spelling of an attempt's key.
    SW_INTENT_ATTEMPT_KEY => "Key the answer attempt-<n>, as the decisions View's answer_key names it, and send kernel.operation.answer.v1 again.",
    /// An ask nobody answered before its deadline, after its expiry policy applied.
    SW_DECISION_EXPIRED => "Read sw://views/operation?operation=<op_ID> for what the expiry did; send the call again under a new key when the person can answer.",
    /// The person an ask was addressed to rejected it.
    SW_DECISION_REJECTED => "The person said no: note it with kernel.operation.note.v1, and ask again only after something changes.",
    /// An interaction attempt nobody answered before its deadline.
    SW_INTERACTION_EXPIRED => "Read sw://views/operation?operation=<op_ID>; send the call again under a new key when the person is there to answer.",
    /// An always reply on a daemon that keeps no saved approvals, or a save it could not
    /// make.
    SW_APPROVAL_STORE => "Reply once rather than always with kernel.operation.answer.v1: this daemon keeps no saved approvals.",
    /// A capability only the kernel submits.
    SW_CAPABILITY_KERNEL => "Reply always to the ask with kernel.operation.answer.v1 instead.",
    /// The daemon is giving way and admits nothing new.
    SW_DAEMON_GIVING_WAY => "Retry the same call with the same key: the next connection reaches the daemon that takes over, as the daemon View shows.",
    /// An Operation abandoned with its recorded consequence, as the fixtures name it.
    SW_OPERATION_ABANDONED => "Read sw://views/operation?operation=<op_ID> for the consequence it recorded; send the call again under a new key if the work is still wanted.",
    /// An undo of an Operation that has not settled, so what it did is not known yet.
    SW_OPERATION_UNSETTLED => "Cancel it with kernel.operation.cancel.v1, or wait in sw://views/operation?operation=<op_ID> and undo it once it settles.",
    /// An undo of an Operation whose compensation finds nothing it made to reverse.
    SW_UNDO_NO_EFFECT => "Nothing it did remains: note that on it with kernel.operation.note.v1.",
    /// An undo whose compensation cannot derive the reverse Operation's arguments.
    SW_UNDO_ARGUMENTS => "Read sw://views/operation?operation=<op_ID> for what it did, and call the capability that reverses it with those arguments yourself.",
    /// An Operation Intent that only a root Operation takes, sent to the daemon's lifetime.
    SW_INTENT_PARENT => "Send it to the root Operation a tool result names, not the daemon's lifetime; the generations View lists them.",
    /// Operations in flight pin code this build lacks: a capability it does not register,
    /// or a recovery revision it neither has nor proves by an interrupted history.
    SW_GENERATION_PINNED => "Read the generations View for the Operations that pin it; let them finish under the build that accepted them, or abandon them with kernel.operation.abandon.v1.",
    /// The Operation was cancelled.
    SW_CANCELLED => "Read sw://views/operation?operation=<op_ID> for who cancelled it; send the call again under a new key if the work is still wanted.",
    /// A View asked past its budget; a continuation follows.
    SW_VIEW_BUDGET => "Read on from the omissions' continuation with cursor=<continuation>, as sw mcp read <view> --arg cursor=<continuation> does.",
    /// A View no fold names.
    SW_VIEW_UNKNOWN => "Read the registry View; resources/list and sw mcp read --help name the Views this daemon serves.",
    /// An evidence reference the store does not hold, or the reader may not see.
    SW_EVIDENCE_UNKNOWN => "Name an ev_ reference that a result or a View's evidence lists, as sw://evidence/<ev_ID>; an Operation is read as sw://views/operation?operation=<op_ID>.",
    /// An evidence selector that selects nothing in the retained document.
    SW_EVIDENCE_SELECTOR => "Read sw://evidence/<ev_ID> with no selector for its members, then select one of them, such as /records/0.",
    /// The store failed under a read.
    SW_STORE => "Retry the same call with the same key; if it fails again, the daemon View names the log to report it from.",
    /// The store's volume is below its free-space floor, so nothing new is admitted until
    /// space is freed; accepted work settles.
    SW_STORE_HEADROOM => "Free space on the volume that holds swd.db; sw readiness daemon names how much is free against the floor. Then retry the same call with the same key.",
    /// A recovery that cannot find code for the pinned schema.
    SW_RECOVERY_BLOCKED => "Install the build that registers the pinned capability with sw daemon install, or abandon the Operation with kernel.operation.abandon.v1.",
    /// An Operation Intent for an Operation that has recorded its result, as the fixtures
    /// name it.
    SW_OPERATION_FINISHED => "Read sw://views/operation?operation=<op_ID> for its result; send a new call under a new key to act again.",
    /// A steer or queue that names an argument member its capability does not let it change.
    SW_STEER_ARGUMENTS => "Read sw://views/registry?capability=<capability> for the members a steer may change.",
    /// A composite's child ended other than succeeded, which fails the composite.
    SW_CHILD_FAILED => "Read sw://views/operation?operation=<op_ID> of the child the message names, and note what you conclude with kernel.operation.note.v1.",
    /// A trigger delivered to an Operation that does not recur.
    SW_OPERATION_NOT_RECURRING => "Send the read again under a new key; kernel.operation.trigger.v1 takes only a recurring read.",
    /// The source budget a recurring read is charged to holds no token.
    SW_SOURCE_BUDGET_EMPTY => "Retry the same call with the same key once the source refills; the Views it feeds still answer.",
    /// A View row a notification rule cannot key or read.
    SW_VIEW_ROW => "Read the notifications View for the rule and the row it could not read.",
    /// A delegation that names no grant this log holds.
    SW_DELEGATION_UNKNOWN => "The person grants one with sw agent grant; name the granted_by Decision it prints.",
    /// A delegation presented for another run, ceiling or person than its grant's.
    SW_DELEGATION_MISMATCH => "Present the delegation its grant names, as sw agent grant printed it.",
    /// A delegation whose grant has not begun to hold.
    SW_DELEGATION_INACTIVE => "Read the decisions View: the grant waits on the person's answer there.",
    /// A delegation whose grant the person cancelled, abandoned or refused.
    SW_DELEGATION_REVOKED => "The person it acts for grants a new one with sw agent grant.",
    /// A delegated run whose admission bucket holds no token until it refills.
    SW_DELEGATION_EXHAUSTED => "Retry the same call with the same key after the refill time the message names; Views may still be read.",
    /// A grant for a run that holds a grant in force: one run has one ceiling.
    SW_DELEGATION_HELD => "Act under the grant the run holds; sw agent grant gives another run its own.",
    /// A grant that names no ceiling the policy holds.
    SW_CEILING_UNKNOWN => "Name a ceiling the policy holds, a rule file ceilings/<ceiling>.yaml beside config.toml, in sw agent grant.",
    /// A capability a run registers outside its own namespace, or twice.
    SW_RUN_CAPABILITY => "Register it once under the run's own namespace, run.<run>.<name>.v1; the registry View lists what the run registered.",
    /// A note written against a count of notes that is no longer the Operation's.
    SW_NOTE_REVISION => "Read sw://views/operation?operation=<op_ID> for how many notes it has, and send the note again with that revision.",
    /// A proxy presented to a daemon it was not issued for.
    SW_PROXY_AUDIENCE => "Read the machines View for the owner of what the Intent acts on, and send it to this daemon's socket again with the same key; the daemon that owns it decides it.",
    /// A proxy presented by a daemon that did not issue it.
    SW_PROXY_ISSUER => "Read the peers View for the daemon that issued it; only that daemon presents it.",
    /// A proxy past its expiry.
    SW_PROXY_EXPIRED => "Retry the same call with the same key at the daemon that carried it; it issues a new proxy.",
    /// A proxy that carries neither a person nor a delegated run with its grant.
    SW_PROXY_PRINCIPAL => "Send the Intent as the person, or as a run under a grant from sw agent grant.",
    /// A proxied run's credential that outlives its grant.
    SW_PROXY_RUN => "Retry the same call with the same key once sw agent grant has given the run a grant in force.",
    /// A proxy whose person is not the one its run acts for.
    SW_PROXY_PERSON => "Send the Intent as the person the run acts for; the peers View names the daemons that carry it.",
    /// A proxy whose login is not the one this daemon's enrolment of the carrier recorded.
    SW_PROXY_LOGIN => "Read the peers View for the login each enrolment recorded, and enrol the daemon again with sw daemon enroll if its node changed hands.",
    /// A proxy credential that does not decode or names nothing it covers.
    SW_PROXY_CREDENTIAL => "Retry the same call with the same key at the daemon that carried it; it issues a well-formed proxy.",
    /// An Intent outside the one its proxy carries.
    SW_PROXY_SCOPE => "Retry the same call with the same key at the daemon on your own host; it carries exactly that one Intent to its owner.",
    /// An export in a format no adapter writes.
    SW_EXPORT_FORMAT => "Read sw://views/export?operation=<op_ID>&format=atif, or format=otlp-json.",
    /// An Operation's output carried a claim naming another writer than the Operation itself.
    SW_CLAIM_WRITER_FORBIDDEN => "Omit the writer member in observer claim output, or assert through claims.assert.v1; read the claims View for each claim's writer.",
    /// A resource that was previously deleted reappeared in provider inventory.
    SW_DELETE_RESURRECTED => "Read sw://views/machines for the machine that reappeared after delete, and inspect the provider console or retry machine.delete.v1 under a new key.",
    /// Provider inventory reported cloud resources on the configured account not tracked by this daemon.
    SW_UNTRACKED_CLOUD_RESOURCES => "Read sw://views/machines and sw://views/notifications for the untracked cloud resources found on the provider account, then adopt or destroy them.",
    /// A provider's billing, TTL, or quota controls cannot be managed automatically by the daemon.
    SW_BILLING_UNMANAGEABLE => "Read sw://views/notifications and sw://views/providers for the billing or quota condition that prevents automatic cost management, then check the provider account directly.",
}

/// Whether the cause a reason names can pass with nothing changed by whoever sent the call.
/// A recurring read that fails reads again on its schedule only when its reason is
/// transient (crate::schedule): a permanent one would fail every read alike, so it ends the
/// Operation failed with that reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Persistence {
    /// It may pass on its own: a source unavailable, busy or still starting, a budget that
    /// refills, a wait, a process lost under the call. A reason no crate classifies is
    /// transient, so a read whose failure nobody classified keeps reading, as every failed
    /// read did before reasons were classified.
    #[default]
    Transient,
    /// It holds until the call or the configuration changes: an unknown subject, invalid
    /// arguments, a refused Decision.
    Permanent,
}

impl Persistence {
    pub fn is_transient(&self) -> bool {
        *self == Persistence::Transient
    }
}

/// One reason's [`Persistence`], as the crate that writes the reason declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class {
    pub reason: Reason,
    pub persistence: Persistence,
}

/// `reason` holds until the call or the configuration changes.
pub const fn permanent(reason: Reason) -> Class {
    Class {
        reason,
        persistence: Persistence::Permanent,
    }
}

/// `reason` may pass on its own.
pub const fn transient(reason: Reason) -> Class {
    Class {
        reason,
        persistence: Persistence::Transient,
    }
}

/// The kernel's reasons whose persistence a caller or a recurring read acts on. The rest
/// are transient by default.
pub const CLASSES: &[Class] = &[
    // Arguments and subjects a call names that this daemon cannot serve: the same call is
    // refused the same way until it names another.
    permanent(SW_ARGUMENTS_INVALID),
    permanent(SW_CAPABILITY_UNKNOWN),
    permanent(SW_INTENT_ARGUMENTS),
    permanent(SW_STEER_ARGUMENTS),
    permanent(SW_ENTRY_TOO_LARGE),
    permanent(SW_VIEW_UNKNOWN),
    permanent(SW_EVIDENCE_UNKNOWN),
    permanent(SW_EVIDENCE_SELECTOR),
    permanent(SW_OPERATION_UNKNOWN),
    permanent(SW_EXPORT_FORMAT),
    // A Decision that refused the question, or a ceiling that does not hold it: only the
    // person changes it.
    permanent(SW_DECISION_DENIED),
    permanent(SW_ACCESS_REVOKED),
    permanent(SW_DECISION_CEILING),
    permanent(SW_CEILING_UNKNOWN),
    // Unavailable, busy or waiting: the same call may pass later.
    transient(SW_EFFECT_FAILED),
    transient(SW_EFFECT_TIMEOUT),
    transient(SW_PROCESS_LOSS),
    transient(SW_LEASE_HELD),
    transient(SW_BUDGET_EXHAUSTED),
    transient(SW_SOURCE_BUDGET_EMPTY),
    transient(SW_DELEGATION_EXHAUSTED),
    transient(SW_DELEGATION_INACTIVE),
    transient(SW_DAEMON_GIVING_WAY),
    transient(SW_MODULE_STARTING),
    transient(SW_STORE),
    transient(SW_STORE_HEADROOM),
    // The work that kept the boundary from holding settles or is resolved.
    transient(SW_CHECKPOINT_BOUNDARY),
    // The composite that names the resource settles or is cancelled.
    transient(SW_CHECKPOINT_COMPOSITE),
    // The Operation that pins the checkpoint settles, or a newer seal supersedes it.
    transient(SW_CHECKPOINT_PINNED),
    // A person establishes the restored daemon's ownership.
    transient(SW_RESTORE_UNESTABLISHED),
    // The same copy restores alike.
    permanent(SW_RESTORE_UNREADABLE),
    // Forging another writer's stamp fails identically until the caller stops supplying it.
    permanent(SW_CLAIM_WRITER_FORBIDDEN),
];

/// The persistence of every reason a composition classifies: the kernel's and those its
/// families add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classes {
    by_reason: std::collections::BTreeMap<Reason, Persistence>,
}

impl Default for Classes {
    /// The kernel's own classes.
    fn default() -> Self {
        let mut classes = Self {
            by_reason: std::collections::BTreeMap::new(),
        };
        classes.add(CLASSES);
        classes
    }
}

impl Classes {
    /// These classes and `classes`; a later class of a reason replaces an earlier one.
    pub fn add(&mut self, classes: &[Class]) -> &mut Self {
        for class in classes {
            self.by_reason
                .insert(class.reason.clone(), class.persistence);
        }
        self
    }

    /// `reason`'s persistence: transient unless a crate classified it permanent.
    pub fn of(&self, reason: &Reason) -> Persistence {
        self.by_reason.get(reason).copied().unwrap_or_default()
    }

    /// Every classified reason with its persistence, in name order.
    pub fn iter(&self) -> impl Iterator<Item = (&Reason, Persistence)> {
        self.by_reason.iter().map(|(r, p)| (r, *p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_nobody_classifies_is_transient_and_a_family_class_adds_to_the_kernels() {
        let mut classes = Classes::default();
        assert_eq!(classes.of(&SW_ARGUMENTS_INVALID), Persistence::Permanent);
        assert_eq!(classes.of(&SW_EFFECT_FAILED), Persistence::Transient);
        let family = Reason::new("SW_FAMILY_SUBJECT_UNKNOWN");
        assert_eq!(classes.of(&family), Persistence::Transient);
        classes.add(&[permanent(Reason::new("SW_FAMILY_SUBJECT_UNKNOWN"))]);
        assert_eq!(classes.of(&family), Persistence::Permanent);
        // A reason read back from the journal is classified by its text.
        let read = Reason::read("SW_FAMILY_SUBJECT_UNKNOWN".to_owned());
        assert_eq!(classes.of(&read), Persistence::Permanent);
        let mut seen = std::collections::BTreeSet::new();
        for class in CLASSES {
            assert!(
                ALL.contains(&class.reason),
                "{} is no kernel reason",
                class.reason
            );
            assert!(
                seen.insert(&class.reason),
                "{} classified twice",
                class.reason
            );
        }
    }

    #[test]
    fn every_reason_is_named_once_and_written_as_its_constant() {
        let mut seen = std::collections::BTreeSet::new();
        for reason in ALL {
            assert!(reason.as_str().starts_with("SW_"), "{reason}");
            assert!(seen.insert(reason.as_str()), "{reason} twice");
        }
        assert_eq!(SW_ENTRY_UNKNOWN.as_str(), "SW_ENTRY_UNKNOWN");
    }
}
