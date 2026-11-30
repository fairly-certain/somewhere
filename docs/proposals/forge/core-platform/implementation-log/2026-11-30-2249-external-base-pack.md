# 2026-11-30-2249-external-base-pack

## Date

2026-11-30

## Slice

external-base-pack

## Host

Linux amd64, local Firecracker.

## Brief

Connect an external workload pack to the protected Firecracker base builder.

## Outcome

The source capture freezes an administrator-approved archive and its helper identity. Public build admission checks the same pin. Guest data preparation keeps the existing access envelope, boot checks and leases. It runs the verified helper as the guest account. Sealing and clone inspection verify local data through the same pinned code.

## Commit

`feat: admit external workload packs for protected base builds (phase 2)`

## Not verified

Live workload publication and ticket startup require the external pack and native Firecracker checks.
