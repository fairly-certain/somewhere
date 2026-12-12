# 2026-12-12-1344-ambiguous-screen-start

## Date

2026-12-12

## Slice

ambiguous-screen-start

## Host

Linux amd64, isolated Boat sandbox.

## Brief

Round 2, Phase 2 of the desktop session quality plan. Clean up a federated screen offer whose reply is lost or malformed before registration.

## Outcome

The viewer retains the original daemon, node, session and ownership through registration. Failure requests an exact stop. Cancellation or an unreachable peer leaves that identity in the existing retry queue. The regression simulates accepted synthetic and display offers with a lost reply, missing readiness or cancellation.

## Commit

`fix: stop unregistered screen offers (Round 2, Phase 2)`

## Not verified

Live sessions, host expiry and recovery after a daemon restart. See [F210](../findings/F210.md).
