---- MODULE ObservationFlow ----

EXTENDS Naturals, Sequences

\* One source, one optional row, one token and two reads. View opening has no source effect.
Rows == {"none", "present"}

VARIABLES phase, rows, previous, reading, complete, coverage, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows

vars == <<phase, rows, previous, reading, complete, coverage, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

Init == phase = "waiting"
        /\ rows = "none"
        /\ previous = "none"
        /\ reading = "none"
        /\ complete = FALSE
        /\ coverage = "unchecked"
        /\ freshness = "unknown"
        /\ budget = 1
        /\ reads = 0
        /\ trigger = FALSE
        /\ notified = FALSE
        /\ seen = FALSE
        /\ oldSeen = FALSE
        /\ oldRows = "none"

ScheduleOrTrigger ==
    /\ phase = "waiting" /\ reads < 2
    /\ phase' = "due"
    /\ trigger' = TRUE
    /\ UNCHANGED <<rows, previous, reading, complete, coverage, freshness, budget, reads, notified, seen, oldSeen, oldRows>>

BudgetEmpty ==
    /\ phase = "due" /\ budget = 0
    /\ phase' = "delayed"
    /\ UNCHANGED <<rows, previous, reading, complete, coverage, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

Refill ==
    /\ phase = "delayed"
    /\ phase' = "due"
    /\ budget' = 1
    /\ UNCHANGED <<rows, previous, reading, complete, coverage, freshness, reads, trigger, notified, seen, oldSeen, oldRows>>

ReadSource ==
    /\ phase = "due" /\ budget = 1
    /\ phase' = "reading"
    /\ budget' = 0
    /\ reads' = reads+1
    /\ previous' = rows
    /\ trigger' = FALSE
    /\ notified' = FALSE
    /\ oldSeen' = seen
    /\ oldRows' = rows
    /\ UNCHANGED <<rows, reading, complete, coverage, freshness, notified, seen>>

ReadHasRows ==
    /\ phase = "reading"
    /\ phase' = "recorded"
    /\ reading' = "present"
    /\ coverage' = "checked"
    /\ complete' = TRUE
    /\ UNCHANGED <<rows, previous, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

ReadEmpty ==
    /\ phase = "reading"
    /\ phase' = "recorded"
    /\ reading' = "none"
    /\ coverage' = "checked"
    /\ complete' = TRUE
    /\ UNCHANGED <<rows, previous, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

ReadUnavailable ==
    /\ phase = "reading"
    /\ phase' = "recorded"
    /\ reading' = "unavailable"
    /\ coverage' = "unavailable"
    /\ complete' = FALSE
    /\ UNCHANGED <<rows, previous, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

ReadIncomplete ==
    /\ phase = "reading"
    /\ phase' = "recorded"
    /\ reading' = "incomplete"
    /\ coverage' = "checked"
    /\ complete' = FALSE
    /\ UNCHANGED <<rows, previous, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

PublishComplete ==
    /\ phase = "recorded" /\ complete
    /\ phase' = "published"
    /\ rows' = reading
    /\ freshness' = "current"
    /\ notified' = (seen /\ reading # rows)
    /\ seen' = TRUE
    /\ UNCHANGED <<previous, reading, complete, coverage, budget, reads, trigger, oldSeen, oldRows>>

PublishPartialOrFailed ==
    /\ phase = "recorded" /\ ~complete
    /\ phase' = "published"
    /\ freshness' = IF rows = "none" THEN "unknown" ELSE "stale"
    /\ notified' = FALSE
    /\ seen' = TRUE
    /\ UNCHANGED <<rows, previous, reading, complete, coverage, budget, reads, trigger, oldSeen, oldRows>>

WaitForNextRead ==
    /\ phase = "published"
    /\ phase' = "waiting"
    /\ UNCHANGED <<rows, previous, reading, complete, coverage, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

OpenClientView ==
    /\ phase = "waiting"
    /\ UNCHANGED <<phase, rows, previous, reading, complete, coverage, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

AgeRows ==
    /\ phase = "waiting" /\ seen
    /\ freshness' = "stale"
    /\ UNCHANGED <<phase, rows, previous, reading, complete, coverage, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

BoundReached ==
    /\ phase = "waiting" /\ reads = 2
    /\ UNCHANGED <<phase, rows, previous, reading, complete, coverage, freshness, budget, reads, trigger, notified, seen, oldSeen, oldRows>>

Next == ScheduleOrTrigger
        \/ BudgetEmpty
        \/ Refill
        \/ ReadSource
        \/ ReadHasRows
        \/ ReadEmpty
        \/ ReadUnavailable
        \/ ReadIncomplete
        \/ PublishComplete
        \/ PublishPartialOrFailed
        \/ WaitForNextRead
        \/ OpenClientView
        \/ AgeRows
        \/ BoundReached

Spec == Init /\ [][Next]_vars

UnavailableIsNotEmpty == coverage = "unavailable" => ~complete

FailedReadKeepsRows == phase = "published" /\ ~complete => rows = previous

CompleteReadReplacesRows == phase = "published" /\ complete => rows = reading

FirstReadingDoesNotNotify == phase = "published" /\ ~oldSeen => ~notified

NotificationNeedsChange == notified => (seen /\ rows # oldRows)

SourceBudgetRespected == budget \in 0..1 /\ reads \in 0..2

TriggerDoesNotClaimRead == phase \in {"due", "delayed"} => trigger

====
