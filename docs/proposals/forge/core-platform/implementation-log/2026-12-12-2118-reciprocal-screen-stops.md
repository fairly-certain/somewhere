# 2026-12-12-2118-reciprocal-screen-stops

## Date

2026-12-12

## Slice

reciprocal-screen-stops

## Host

Linux amd64, isolated Boat sandbox.

## Brief

Round 7. Check what happens when two peers stop viewing each other at the same time.

## Outcome

Each daemon held its host lock while waiting for the other daemon to acquire its own host lock. Explicit stops, revocation and lockdown now release the host lock after local hosted work. The view lock still serializes outgoing cleanup. A mock agent test suspends an outgoing stop and checks that the peer can stop only the matching hosted session.

## Commit

`fix: let reciprocal screen stops cross without blocking (Round 7)`

## Not verified

Live Linux and Mac sessions, capture and input. The test uses an offline federation fixture.
