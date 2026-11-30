---- MODULE TicketFlow ----

EXTENDS Naturals, Sequences

\* One ticket, one provider and one sequential provisioning plan. Standard create only.
Plan(p) == IF p = "apple"
    THEN <<"machine", "credentials", "companion", "repositories", "build", "stack">>
    ELSE <<"machine", "database", "credentials", "companion", "services">>
Provisioning == {"provision", "cancelling"}

VARIABLES phase, provider, stages, completed, machine, workflow, usable, selected, checked, cancel, cleanup

vars == <<phase, provider, stages, completed, machine, workflow, usable, selected, checked, cancel, cleanup>>

Init == phase = "ticket"
        /\ provider = "apple"
        /\ stages = <<>>
        /\ completed = 0
        /\ machine = "absent"
        /\ workflow = FALSE
        /\ usable = FALSE
        /\ selected = FALSE
        /\ checked = FALSE
        /\ cancel = FALSE
        /\ cleanup = "none"

ChooseFirecracker ==
    /\ phase = "ticket" /\ provider = "apple"
    /\ provider' = "firecracker"
    /\ UNCHANGED <<phase, stages, completed, machine, workflow, usable, selected, checked, cancel, cleanup>>

CheckHostAndBase ==
    /\ phase = "ticket"
    /\ phase' = "preflight"
    /\ UNCHANGED <<provider, stages, completed, machine, workflow, usable, selected, checked, cancel, cleanup>>

SubmitCreate ==
    /\ phase = "preflight"
    /\ phase' = "provision"
    /\ workflow' = TRUE
    /\ stages' = Plan(provider)
    /\ UNCHANGED <<provider, completed, machine, usable, selected, checked, cancel, cleanup>>

StageSucceeds ==
    /\ phase = "provision" /\ completed < Len(stages)
    /\ completed' = completed + 1
    /\ machine' = "running"
    /\ selected' = (selected \/ stages[completed + 1] \in {"repositories", "services"})
    /\ UNCHANGED <<phase, provider, stages, workflow, usable, checked, cancel, cleanup>>

StageFails ==
    /\ phase = "provision" /\ completed < Len(stages)
    /\ phase' = "incomplete"
    /\ workflow' = FALSE
    /\ UNCHANGED <<provider, stages, completed, machine, usable, selected, checked, cancel, cleanup>>

ProvisionFinishes ==
    /\ phase = "provision" /\ completed = Len(stages)
    /\ phase' = "verify"
    /\ workflow' = FALSE
    /\ UNCHANGED <<provider, stages, completed, machine, usable, selected, checked, cancel, cleanup>>

VerifyRepositoriesAndServices ==
    /\ phase = "verify" /\ selected /\ machine = "running"
    /\ phase' = "working"
    /\ checked' = TRUE
    /\ usable' = TRUE
    /\ UNCHANGED <<provider, stages, completed, machine, workflow, selected, cancel, cleanup>>

VerificationFails ==
    /\ phase = "verify"
    /\ phase' = "incomplete"
    /\ UNCHANGED <<provider, stages, completed, machine, workflow, usable, selected, checked, cancel, cleanup>>

CancelCreate ==
    /\ phase = "provision"
    /\ phase' = "cancelling"
    /\ cancel' = TRUE
    /\ UNCHANGED <<provider, stages, completed, machine, workflow, usable, selected, checked, cleanup>>

NoMachineToClean ==
    /\ phase = "cancelling" /\ machine = "absent"
    /\ phase' = "cancelled"
    /\ workflow' = FALSE
    /\ cleanup' = "unneeded"
    /\ UNCHANGED <<provider, stages, completed, machine, usable, selected, checked, cancel>>

CleanupStopsMachine ==
    /\ phase = "cancelling" /\ machine = "running"
    /\ phase' = "cancelled"
    /\ machine' = "stopped"
    /\ workflow' = FALSE
    /\ cleanup' = "succeeded"
    /\ UNCHANGED <<provider, stages, completed, usable, selected, checked, cancel>>

CleanupCannotStop ==
    /\ phase = "cancelling" /\ machine = "running"
    /\ phase' = "cancelled"
    /\ workflow' = FALSE
    /\ cleanup' = "failed"
    /\ UNCHANGED <<provider, stages, completed, machine, usable, selected, checked, cancel>>

Sleep ==
    /\ phase = "working"
    /\ phase' = "sleeping"
    /\ machine' = "stopped"
    /\ usable' = FALSE
    /\ UNCHANGED <<provider, stages, completed, workflow, selected, checked, cancel, cleanup>>

Wake ==
    /\ phase = "sleeping"
    /\ phase' = "working"
    /\ machine' = "running"
    /\ usable' = TRUE
    /\ UNCHANGED <<provider, stages, completed, workflow, selected, checked, cancel, cleanup>>

DeleteByNewDecision ==
    /\ phase \in {"working", "sleeping", "incomplete", "cancelled"} /\ machine # "absent"
    /\ phase' = "removed"
    /\ machine' = "absent"
    /\ usable' = FALSE
    /\ UNCHANGED <<provider, stages, completed, workflow, selected, checked, cancel, cleanup>>

RetainForInspection ==
    /\ phase \in {"incomplete", "cancelled", "removed"}
    /\ UNCHANGED <<phase, provider, stages, completed, machine, workflow, usable, selected, checked, cancel, cleanup>>

Next == ChooseFirecracker
        \/ CheckHostAndBase
        \/ SubmitCreate
        \/ StageSucceeds
        \/ StageFails
        \/ ProvisionFinishes
        \/ VerifyRepositoriesAndServices
        \/ VerificationFails
        \/ CancelCreate
        \/ NoMachineToClean
        \/ CleanupStopsMachine
        \/ CleanupCannotStop
        \/ Sleep
        \/ Wake
        \/ DeleteByNewDecision
        \/ RetainForInspection

Spec == Init /\ [][Next]_vars

OrderedStages == completed \in 0..Len(stages)

WorkflowOwnsProvisioning == phase \in Provisioning => workflow

CompleteBeforeVerification == phase \in {"verify", "working", "sleeping"} => completed = Len(stages)

UseNeedsVerification == usable => (checked /\ selected /\ machine = "running" /\ completed = Len(stages))

CancellationPreservesMachine == phase = "cancelled" /\ completed > 0 => machine # "absent"

SuccessfulCleanupStops == phase = "cancelled" /\ cleanup = "succeeded" => machine = "stopped"

DeletionIsExplicit == phase = "removed" => machine = "absent"

====
