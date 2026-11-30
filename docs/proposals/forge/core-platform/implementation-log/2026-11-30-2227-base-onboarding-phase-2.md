# 2026-11-30-2227-base-onboarding-phase-2

## Date

2026-11-30

## Slice

base-onboarding-phase-2

## Host

Linux amd64, local Firecracker.

## Brief

Run the first external workload pack through fresh-host onboarding and identify the earliest base-construction blockers.

## Outcome

The native preview accepts the split runtime companion and names missing manifest digests. Source capture and fresh base preview refuse a missing repository catalog before a builder can be reserved.

## Commit

`fix: report missing Firecracker base inputs before allocation (phase 2)`

## Not verified

External pack data execution, application base publication and ticket guest readiness await the integration in [F204](../findings/F204.md).
