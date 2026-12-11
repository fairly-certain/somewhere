# 2026-12-11-0042-cold-start-network-refusal

## Date

2026-12-11

## Slice

cold-start-network-refusal

## Host

Linux amd64, Firecracker.

## Brief

After a host reboot a cold wake could return six network errors, exhaust the operation's restart limit and leave the machine in preparation with no VMM.

## Outcome

Cold wake checks the network boot ID before reserving a launch. A stale network now yields one HTTP 409 refusal with the recovery command. A disposable daemon replay confirmed the CLI and operation journal carry the provider error, and the repaired host woke the affected machine.

## Commit

`fix: report a stale Firecracker network before reserving a cold start`

## Not verified

Installation of the updated privileged runtime on the affected host.
