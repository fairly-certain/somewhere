---- MODULE OperationFlow ----

EXTENDS Naturals, Sequences

\* One request, one resource and at most one child. Recovery retries at most once.
TerminalResults == {"succeeded", "failed", "cancelled", "faulted", "outcome_unknown"}

VARIABLES phase, allowed, lease, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut

vars == <<phase, allowed, lease, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

Init == phase = "request"
        /\ allowed = FALSE
        /\ lease = FALSE
        /\ intent = FALSE
        /\ begun = FALSE
        /\ active = FALSE
        /\ child = FALSE
        /\ cancel = FALSE
        /\ result = "none"
        /\ restarts = 0
        /\ effect \in {"repeatable_read", "idempotent_write", "reconcilable_write", "non_replayable"}
        /\ retrySeen = FALSE
        \* History: the cancel was accepted while the Operation waited on its child.
        /\ cancelWaiting = FALSE
        \* History: a person's resolve released the Lease an unknown outcome kept.
        /\ resolved = FALSE
        \* History: an attempt timed out via Driver::expire -> Kernel::effect_timed_out.
        /\ timedOut = FALSE

Refuse ==
    /\ phase = "request"
    /\ phase' = "refused"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

Ask ==
    /\ phase = "request"
    /\ phase' = "approval"
    /\ intent' = TRUE
    /\ UNCHANGED <<allowed, lease, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

Allow ==
    /\ phase = "request"
    /\ phase' = "pin"
    /\ allowed' = TRUE
    /\ UNCHANGED <<lease, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

Approve ==
    /\ phase = "approval"
    /\ phase' = "pin"
    /\ allowed' = TRUE
    /\ UNCHANGED <<lease, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

RejectOrExpire ==
    /\ phase = "approval"
    /\ phase' = "result"
    /\ result' = "failed"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

Acquire ==
    /\ phase = "pin"
    /\ phase' = "accepted"
    /\ lease' = TRUE
    /\ intent' = TRUE
    /\ UNCHANGED <<allowed, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

LeaseHeld ==
    /\ phase = "pin"
    /\ phase' = "lease_wait"
    /\ intent' = TRUE
    /\ UNCHANGED <<allowed, lease, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

LeaseReleased ==
    /\ phase = "lease_wait"
    /\ phase' = "accepted"
    /\ lease' = TRUE
    /\ UNCHANGED <<allowed, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

RetrySameKey ==
    /\ intent /\ ~retrySeen
    /\ retrySeen' = TRUE
    /\ UNCHANGED <<phase, allowed, lease, intent, begun, active, child, cancel, result, restarts, effect, cancelWaiting, resolved, timedOut>>

Begin ==
    /\ phase = "accepted" /\ allowed /\ lease /\ intent
    /\ phase' = "running"
    /\ begun' = TRUE
    /\ active' = TRUE
    /\ UNCHANGED <<allowed, lease, intent, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

WaitOnChild ==
    /\ phase = "running" /\ ~cancel
    /\ phase' = "dependency"
    /\ child' = TRUE
    /\ active' = FALSE
    /\ UNCHANGED <<allowed, lease, intent, begun, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

ChildReturns ==
    /\ phase = "dependency"
    /\ phase' = "running"
    /\ child' = FALSE
    /\ active' = TRUE
    /\ UNCHANGED <<allowed, lease, intent, begun, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

CancelBeforeEffect ==
    /\ phase \in {"approval", "pin", "lease_wait", "accepted"}
    /\ phase' = "result"
    /\ result' = "cancelled"
    /\ cancel' = TRUE
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

CancelWaitingParent ==
    /\ phase = "dependency"
    /\ phase' = "completing"
    /\ cancel' = TRUE
    /\ cancelWaiting' = TRUE
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, result, restarts, effect, retrySeen, resolved, timedOut>>

CancelInFlight ==
    /\ phase = "running" /\ ~cancel
    /\ cancel' = TRUE
    /\ UNCHANGED <<phase, allowed, lease, intent, begun, active, child, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* An interruptible effect is stopped by the cancel and ends cancelled; a reconcilable
\* write is never interrupted. Interruptibility is declared in the kernel
\* (CapabilityDecl.interruptible, false by default; kernel.rs interrupt checks it and the
\* class), so a read or an idempotent write may be non-interruptible too: guarding on the
\* class alone lets more Operations end cancelled than the kernel does, which is safe.
\* Not modelled: a cancel during the recovery lookup, and a cancel before a crash, after
\* which the kernel ends an interrupted non-replayable write cancelled at reopen where
\* this model can give only outcome_unknown.
InterruptInFlight ==
    /\ phase = "running" /\ cancel /\ effect # "reconcilable_write"
    /\ phase' = "result"
    /\ active' = FALSE
    /\ result' = "cancelled"
    /\ UNCHANGED <<allowed, lease, intent, begun, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* A cancel accepted while the effect runs does not stop it: its result stands.
EffectReturns ==
    /\ phase = "running"
    /\ phase' = "result"
    /\ active' = FALSE
    /\ result' = "succeeded"
    /\ UNCHANGED <<allowed, lease, intent, begun, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

EffectFails ==
    /\ phase = "running"
    /\ phase' = "result"
    /\ active' = FALSE
    /\ result' = "failed"
    /\ UNCHANGED <<allowed, lease, intent, begun, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

LoseWorker ==
    /\ phase = "running"
    /\ phase' = "recovery"
    /\ active' = FALSE
    /\ UNCHANGED <<allowed, lease, intent, begun, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* Attempt deadline expiry (Driver::expire -> Kernel::effect_timed_out): repeatable reads
\* fail directly without restart amplification (or defer durably in timeout_wait until live
\* children settle, surviving crash/reopen without replay), while writes enter recovery unchanged.
EffectTimedOut ==
    /\ phase = "running"
    /\ active' = FALSE
    /\ timedOut' = TRUE
    /\ IF effect = "repeatable_read"
       THEN /\ phase' = "result"
            /\ result' = "failed"
       ELSE /\ phase' = "recovery"
            /\ UNCHANGED result
    /\ UNCHANGED <<allowed, lease, intent, begun, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved>>

EffectTimedOutWithChild ==
    /\ phase = "running" /\ effect = "repeatable_read"
    /\ phase' = "timeout_wait"
    /\ active' = FALSE
    /\ child' = TRUE
    /\ timedOut' = TRUE
    /\ UNCHANGED <<allowed, lease, intent, begun, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved>>

TimedOutChildSettles ==
    /\ phase = "timeout_wait"
    /\ phase' = "result"
    /\ child' = FALSE
    /\ result' = "failed"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

TimedOutChildUnknown ==
    /\ phase = "timeout_wait"
    /\ phase' = "result"
    /\ child' = FALSE
    /\ result' = "outcome_unknown"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

RecoverReplayable ==
    /\ phase = "recovery" /\ restarts = 0 /\ effect \in {"repeatable_read", "idempotent_write"}
    /\ phase' = "accepted"
    /\ restarts' = restarts + 1
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, cancel, result, effect, retrySeen, cancelWaiting, resolved, timedOut>>

RecoveryLimit ==
    /\ phase = "recovery" /\ restarts = 1
    /\ phase' = "result"
    /\ result' = "faulted"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* A reconcilable write is never interrupted, so its looked-up outcome stands.
RecoverReceipt ==
    /\ phase = "recovery" /\ effect = "reconcilable_write"
    /\ phase' = "result"
    /\ result' = "succeeded"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

UnknownOutcome ==
    /\ phase = "recovery" /\ effect \in {"reconcilable_write", "non_replayable"}
    /\ phase' = "result"
    /\ result' = "outcome_unknown"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* A non-replayable effect whose answer is lost on the way back is never run again: its
\* outcome is unknown (the kernel records failed with the code outcome-unknown). An
\* idempotent write's or a read's lost answer is EffectFails: it may run again.
AnswerLost ==
    /\ phase = "running" /\ effect = "non_replayable"
    /\ phase' = "result"
    /\ active' = FALSE
    /\ result' = "outcome_unknown"
    /\ UNCHANGED <<allowed, lease, intent, begun, child, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* A parent whose child's outcome is unknown takes that unknown (the kernel records failed
\* with the code outcome-unknown, FORGE_CHILD_FAILED), so it keeps its own Lease.
ChildUnknown ==
    /\ phase = "dependency" /\ ~cancel
    /\ phase' = "result"
    /\ child' = FALSE
    /\ result' = "outcome_unknown"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

CancelledChildSettles ==
    /\ phase = "completing"
    /\ phase' = "result"
    /\ child' = FALSE
    /\ result' = "cancelled"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, cancel, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

Publish ==
    /\ phase = "result"
    /\ phase' = "published"
    /\ UNCHANGED <<allowed, lease, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* An unknown keeps what it holds (F192): settling an Operation whose outcome is unknown
\* keeps its Lease, its own or its owner's, until a person's resolve releases it.
Settle ==
    /\ phase = "published" /\ ~child
    /\ phase' = "settled"
    /\ lease' = (lease /\ result = "outcome_unknown")
    /\ UNCHANGED <<allowed, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, resolved, timedOut>>

\* A person resolves the unknown with evidence (kernel.resource.resolve.v1): the Lease goes.
\* Nothing else releases it: not its expiry, not an abandon.
ResolveUnknown ==
    /\ phase = "settled" /\ result = "outcome_unknown" /\ lease
    /\ lease' = FALSE
    /\ resolved' = TRUE
    /\ UNCHANGED <<phase, allowed, intent, begun, active, child, cancel, result, restarts, effect, retrySeen, cancelWaiting, timedOut>>

Done ==
    /\ phase \in {"settled", "refused"}
    /\ UNCHANGED vars

Next == Refuse
        \/ Ask
        \/ Allow
        \/ Approve
        \/ RejectOrExpire
        \/ Acquire
        \/ LeaseHeld
        \/ LeaseReleased
        \/ RetrySameKey
        \/ Begin
        \/ WaitOnChild
        \/ ChildReturns
        \/ CancelBeforeEffect
        \/ CancelWaitingParent
        \/ CancelInFlight
        \/ InterruptInFlight
        \/ EffectReturns
        \/ EffectFails
        \/ LoseWorker
        \/ EffectTimedOut
        \/ EffectTimedOutWithChild
        \/ TimedOutChildSettles
        \/ TimedOutChildUnknown
        \/ RecoverReplayable
        \/ RecoveryLimit
        \/ RecoverReceipt
        \/ UnknownOutcome
        \/ AnswerLost
        \/ ChildUnknown
        \/ CancelledChildSettles
        \/ Publish
        \/ Settle
        \/ ResolveUnknown
        \/ Done

Spec == Init /\ [][Next]_vars

AuthorityBeforeEffects == begun => allowed

IntentBeforeEffects == begun => intent

RunningHoldsLease == active => (lease /\ allowed /\ intent)

AsksBlockEffects == phase = "approval" => ~begun

PublicationHasResult == phase \in {"published", "settled"} => result \in TerminalResults

SettledReleasesLease == (phase = "settled" /\ result # "outcome_unknown") => ~lease

\* An unknown keeps what it holds until a person resolves it (F192).
UnknownKeepsLease == (phase = "settled" /\ result = "outcome_unknown" /\ ~resolved) => lease

ParentWaitsForChild == phase = "settled" => ~child

RetryBound == restarts <= 1

\* A reconcilable write is never interrupted, and a cancel never ends it while its effect
\* is open (kernel.rs must_reconcile): once begun, it ends cancelled only when the cancel
\* came while it waited on its child, with no effect of its own in flight.
ReconcilableOutcomeStands ==
    (effect = "reconcilable_write" /\ begun /\ result = "cancelled") => cancelWaiting

KnownEffectClass == effect \in {"repeatable_read", "idempotent_write", "reconcilable_write", "non_replayable"}

\* A repeatable read that expires via EffectTimedOut never enters recovery or restarts:
\* it concludes failed directly (or waits durably in timeout_wait until its child settles,
\* surviving crash/reopen without replay) and moves only through result -> published -> settled.
TimedOutReadNeverRecovers ==
    (timedOut /\ effect = "repeatable_read") =>
        (phase \in {"timeout_wait", "result", "published", "settled"}
         /\ (phase = "timeout_wait" => (~active /\ child /\ result = "none"))
         /\ (phase # "timeout_wait" => result \in {"failed", "outcome_unknown"}))

====
