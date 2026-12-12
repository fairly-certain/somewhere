# 2026-12-12-1322-guest-repo-sync

## Date

2026-12-12

## Slice

guest-repo-sync

## Host

Linux amd64, Firecracker with guest Git 2.43.0 and host Git 2.53.0.

## Brief

F208. Resolve the checkout and staging paths in the guest and sync into an offline blobless clone.

## Outcome

The previous CLI failed under the assumed home. The new CLI read HOME inside the guest, sent self-contained packs, and checked the requested blobs against the host tree. A disposable guest with an unreachable origin matched the host commit and hashes of two tracked files and one untracked file. A retry reused the commit. The tests cover missing blobs on an existing commit, dirty files and a divergent branch. The focused tests passed 200 repetitions. The cold wake fix also ran on this host. The running privileged runtime matched the build of 8f890e2f. A stopped disposable guest woke in one attempt. The stale-network regression refused the launch before reservation and accepted a retry after repair.

## Commit

`fix: sync offline partial clones under the guest login home`

## Not verified

Treeless clones and a second production provider.
