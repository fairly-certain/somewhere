# 2026-12-12-1356-durable-screen-cleanup

## Date

2026-12-12

## Slice

durable-screen-cleanup

## Host

Linux amd64, isolated Boat sandbox.

## Brief

Round 2, Phase 2. Recover exact screen stops after a viewer daemon restart.

## Outcome

The viewer records the daemon, session and ownership in the local seat store before sending a remote offer or stop. Registration clears the offer record. The daemon retries one pending stop at startup and after each ten-second pause, with a three-second timeout. Acknowledgement clears only the matching view.

## Commit

`fix: recover exact screen stops after restart (Round 2, Phase 2)`

## Not verified

Live sessions, host expiry and loss of the seat store. See [F210](../findings/F210.md).
