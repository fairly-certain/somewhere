---- MODULE CoreLifetime ----

EXTENDS Naturals

\* Abstract lifecycle: two epochs, one root write and one read at a time.

VARIABLES phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady

vars == <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

Init ==
    /\ phase = "configuration"
    /\ registry = FALSE
    /\ locked = FALSE
    /\ epoch = 0
    /\ previousEpoch = 0
    /\ lifetime = "none"
    /\ previousLifetime = "none"
    /\ readActive = FALSE
    /\ writeState = "none"
    /\ admissions = 0
    /\ admissionsAtDrain = 0
    /\ observations = 0
    /\ recoveryReady = FALSE

Compose ==
    /\ phase = "configuration"
    /\ phase' = ("composed")
    /\ registry' = (TRUE)
    /\ UNCHANGED <<locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

OpenStore ==
    /\ phase = "composed"
    /\ phase' = ("store_open")
    /\ locked' = (TRUE)
    /\ UNCHANGED <<registry, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

RefuseStore ==
    /\ phase = "composed"
    /\ phase' = ("failed")
    /\ UNCHANGED <<registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

BeginEpoch ==
    /\ phase = "store_open" /\ epoch < 2
    /\ phase' = ("recovery")
    /\ previousEpoch' = (epoch)
    /\ epoch' = (epoch+1)
    /\ previousLifetime' = (IF lifetime = "lost" THEN "failed" ELSE lifetime)
    /\ lifetime' = ("running")
    /\ UNCHANGED <<registry, locked, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

RebuildRecoveryMetadata ==
    /\ phase = "recovery"
    /\ phase' = ("schedules")
    /\ recoveryReady' = (TRUE)
    /\ UNCHANGED <<registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations>>

AttachObservations ==
    /\ phase = "schedules"
    /\ phase' = ("serving")
    /\ observations' = (1)
    /\ UNCHANGED <<registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, recoveryReady>>

StartupFails ==
    /\ phase \in {"recovery", "schedules"}
    /\ phase' = ("failed")
    /\ locked' = (FALSE)
    /\ recoveryReady' = (FALSE)
    /\ UNCHANGED <<registry, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations>>

AdmitAndDispatchRoot ==
    /\ phase = "serving" /\ admissions = 0
    /\ admissions' = (1)
    /\ writeState' = ("running")
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, admissionsAtDrain, observations, recoveryReady>>

StartRead ==
    /\ phase = "serving" /\ ~readActive
    /\ readActive' = (TRUE)
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

ReadReports ==
    /\ phase = "serving" /\ readActive
    /\ readActive' = (FALSE)
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

WriteReports ==
    /\ phase \in {"serving", "draining"} /\ writeState = "running"
    /\ writeState' = ("recorded")
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, admissions, admissionsAtDrain, observations, recoveryReady>>

GiveWay ==
    /\ phase = "serving"
    /\ phase' = ("draining")
    /\ admissionsAtDrain' = (admissions)
    /\ UNCHANGED <<registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, observations, recoveryReady>>

RefuseRootDuringHandover ==
    /\ phase = "draining"
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

InterruptRead ==
    /\ phase = "draining" /\ readActive
    /\ readActive' = (FALSE)
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

FinishHandover ==
    /\ phase = "draining" /\ writeState # "running" /\ ~readActive
    /\ phase' = ("stopped")
    /\ lifetime' = ("succeeded")
    /\ UNCHANGED <<registry, locked, epoch, previousEpoch, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

CloseStore ==
    /\ phase = "stopped"
    /\ phase' = ("closed")
    /\ locked' = (FALSE)
    /\ UNCHANGED <<registry, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

LoseProcess ==
    /\ phase \in {"serving", "draining"}
    /\ phase' = ("crashed")
    /\ locked' = (FALSE)
    /\ readActive' = (FALSE)
    /\ writeState' = (IF writeState = "running" THEN "lost" ELSE writeState)
    /\ lifetime' = ("lost")
    /\ recoveryReady' = (FALSE)
    /\ UNCHANGED <<registry, epoch, previousEpoch, previousLifetime, admissions, admissionsAtDrain, observations>>

Restart ==
    /\ phase \in {"closed", "crashed"} /\ epoch < 2
    /\ phase' = ("configuration")
    /\ registry' = (FALSE)
    /\ recoveryReady' = (FALSE)
    /\ UNCHANGED <<locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations>>

ReconcileLostWork ==
    /\ phase = "serving" /\ writeState = "lost"
    /\ writeState' = ("recorded")
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, admissions, admissionsAtDrain, observations, recoveryReady>>

Done ==
    /\ phase \in {"closed", "crashed", "failed"}
    /\ UNCHANGED <<phase, registry, locked, epoch, previousEpoch, lifetime, previousLifetime, readActive, writeState, admissions, admissionsAtDrain, observations, recoveryReady>>

Next == Compose
        \/ OpenStore
        \/ RefuseStore
        \/ BeginEpoch
        \/ RebuildRecoveryMetadata
        \/ AttachObservations
        \/ StartupFails
        \/ AdmitAndDispatchRoot
        \/ StartRead
        \/ ReadReports
        \/ WriteReports
        \/ GiveWay
        \/ RefuseRootDuringHandover
        \/ InterruptRead
        \/ FinishHandover
        \/ CloseStore
        \/ LoseProcess
        \/ Restart
        \/ ReconcileLostWork
        \/ Done

Spec == Init /\ [][Next]_vars

RegistryBeforeRuntime == phase \in {"store_open", "recovery", "schedules", "serving", "draining", "stopped"} => registry

RuntimeOwnsStore == phase \in {"store_open", "recovery", "schedules", "serving", "draining", "stopped"} => locked

RecoveryMetadataBeforeServing == phase \in {"serving", "draining"} => recoveryReady

NewEpochAdvances == epoch = 0 \/ epoch = previousEpoch + 1

NoRootAdmissionDuringHandover == phase = "draining" => admissions = admissionsAtDrain

CleanHandoverWaitsForWrites == phase \in {"stopped", "closed"} => writeState # "running"

CleanHandoverInterruptsReads == phase \in {"stopped", "closed"} => ~readActive

CleanLifetimeSucceeds == phase \in {"stopped", "closed"} => lifetime = "succeeded"

ExitReleasesStore == phase \in {"closed", "crashed", "failed"} => ~locked

ObservationIsReattached == observations \in 0..1 /\ (phase = "serving" => observations = 1)

LostWriteRemainsRecorded == writeState = "lost" => admissions = 1

EarlierLifetimeEnds == epoch > 1 => previousLifetime \in {"succeeded", "failed"}

====
