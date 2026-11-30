---- MODULE ClientIntent ----

EXTENDS Naturals

\* One root key, one owning daemon and one explicit same-key retry.

VARIABLES phase, persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven

vars == <<phase, persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

Init ==
    /\ phase = "draft"
    /\ persisted = FALSE
    /\ authority = "none"
    /\ answering = "owner"
    /\ wireAuthority = "none"
    /\ posts = 0
    /\ postsAtLookup = 0
    /\ serverAccepted = FALSE
    /\ operations = 0
    /\ epochChanged = FALSE
    /\ expired = FALSE
    /\ absenceProven = FALSE

Negotiate ==
    /\ phase = "draft"
    /\ phase' = ("negotiated")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

Persist ==
    /\ phase = "negotiated"
    /\ phase' = ("persisted")
    /\ persisted' = (TRUE)
    /\ authority' = ("owner")
    /\ UNCHANGED <<answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

Send ==
    /\ phase = "persisted" /\ answering = authority /\ posts < 2
    /\ phase' = ("on_wire")
    /\ posts' = (posts+1)
    /\ wireAuthority' = (authority)
    /\ UNCHANGED <<persisted, authority, answering, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

OwnerAccepts ==
    /\ phase = "on_wire"
    /\ phase' = ("response")
    /\ operations' = (IF serverAccepted THEN operations ELSE operations+1)
    /\ serverAccepted' = (TRUE)
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, epochChanged, expired, absenceProven>>

OwnerRefuses ==
    /\ phase = "on_wire" /\ ~serverAccepted
    /\ phase' = ("response")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

HearAccepted ==
    /\ phase = "response" /\ serverAccepted
    /\ phase' = ("accepted")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

HearRefused ==
    /\ phase = "response" /\ ~serverAccepted
    /\ phase' = ("refused")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

LoseAnswer ==
    /\ phase = "response"
    /\ phase' = ("uncertain")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

LookupOwner ==
    /\ phase = "uncertain" /\ answering = authority
    /\ phase' = ("lookup")
    /\ postsAtLookup' = (posts)
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, serverAccepted, operations, epochChanged, expired, absenceProven>>

FindOperation ==
    /\ phase = "lookup" /\ serverAccepted
    /\ phase' = ("accepted")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

NoKeyStillCurrent ==
    /\ phase = "lookup" /\ ~serverAccepted /\ ~epochChanged /\ ~expired
    /\ phase' = ("refused")
    /\ absenceProven' = (TRUE)
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired>>

NoKeyNoLongerProof ==
    /\ phase = "lookup" /\ (epochChanged \/ expired)
    /\ phase' = ("unknown")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

OtherDaemonAnswers ==
    /\ phase = "uncertain" /\ answering = authority
    /\ phase' = ("other_daemon")
    /\ answering' = ("other")
    /\ UNCHANGED <<persisted, authority, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

OwnerReturns ==
    /\ phase = "other_daemon"
    /\ phase' = ("uncertain")
    /\ answering' = (authority)
    /\ UNCHANGED <<persisted, authority, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

ExplicitRetrySameKey ==
    /\ phase = "uncertain" /\ posts = 1 /\ answering = authority /\ ~epochChanged /\ ~expired
    /\ phase' = ("persisted")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

EpochChanges ==
    /\ phase = "uncertain" /\ ~epochChanged
    /\ epochChanged' = (TRUE)
    /\ UNCHANGED <<phase, persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, expired, absenceProven>>

ReceiptExpires ==
    /\ phase = "uncertain" /\ ~expired
    /\ expired' = (TRUE)
    /\ UNCHANGED <<phase, persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, absenceProven>>

OperationEnds ==
    /\ phase = "accepted"
    /\ phase' = ("settled")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

ReconcileDraft ==
    /\ phase = "draft"
    /\ UNCHANGED <<phase, persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

LookupUnavailable ==
    /\ phase = "lookup"
    /\ phase' = ("uncertain")
    /\ UNCHANGED <<persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

Done ==
    /\ phase \in {"refused", "unknown", "settled"}
    /\ UNCHANGED <<phase, persisted, authority, answering, wireAuthority, posts, postsAtLookup, serverAccepted, operations, epochChanged, expired, absenceProven>>

Next == Negotiate
        \/ Persist
        \/ Send
        \/ OwnerAccepts
        \/ OwnerRefuses
        \/ HearAccepted
        \/ HearRefused
        \/ LoseAnswer
        \/ LookupOwner
        \/ FindOperation
        \/ NoKeyStillCurrent
        \/ NoKeyNoLongerProof
        \/ OtherDaemonAnswers
        \/ OwnerReturns
        \/ ExplicitRetrySameKey
        \/ EpochChanges
        \/ ReceiptExpires
        \/ OperationEnds
        \/ ReconcileDraft
        \/ LookupUnavailable
        \/ Done

Spec == Init /\ [][Next]_vars

PersistBeforePost == posts > 0 => persisted

PostToRecordedDaemon == posts > 0 => wireAuthority = authority

ReconcileNeverPosts == phase = "lookup" => posts = postsAtLookup

DraftNeverSentByReconcile == phase = "draft" => posts = 0

OneOperationForSameKey == operations \in 0..1

AcceptanceNamesOperation == phase \in {"accepted", "settled"} => (serverAccepted /\ operations = 1)

AbsenceNeedsCurrentReceipt == absenceProven => (~epochChanged /\ ~expired /\ ~serverAccepted)

UnknownIsNotRefused == phase = "unknown" => (epochChanged \/ expired) /\ ~absenceProven

OtherDaemonReceivesNoPost == phase = "other_daemon" => wireAuthority = authority /\ answering # authority

BoundedExplicitRetry == posts \in 0..2

====
