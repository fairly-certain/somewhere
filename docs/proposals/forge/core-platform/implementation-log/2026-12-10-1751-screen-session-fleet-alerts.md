# 2026-12-10-1751-screen-session-fleet-alerts

## Date

2026-12-10

## Slice

screen-session-fleet-alerts

## Host

Linux and macOS

## Brief

Bound screen startup and make remote stops survive a daemon restart. Reconcile Boat's account-wide usage against enrolled peer ownership.

## Outcome

The viewer sets a first-frame deadline and requests a session-scoped stop on quit. The daemon stores pending stops and retries them. The issues projection accepts an absent optional hosts view, and quota reconciliation counts distinct, current peer-owned resources for the same provider account.

## Commit

`fix: persist screen teardown and correct fleet issue coverage` and `fix: reconcile shared provider quotas with peer ownership`

## Not verified

Live playback on GNOME Wayland requires approval of the Linux monitor. See [F207](../findings/F207.md).
