# Complete-volume campaign certificates

Registry schema 59 adds `complete-base-campaigns` after [complete-layout verification](complete-verification.md). The existing selected application probe now writes and checks a fixed marker on every declared filesystem. A separate certificate owner resolves both clones' actual write, cold persistence and checked inactive release records. Certification grants no base publication or ordinary clone access.

For a new complete plan, run the existing inspection/probe workflow on both verification clones. Stop and release each checked write boot, start its inferred persistence boot, reserve it with a new request ID, run the cold probe, then stop and release that boot. New complete probes use `complete-volumes-v1` and schema-2 receipts. Root-only complete layouts still check their one filesystem. Historical schema-1 SQL/Git receipts remain readable and cannot qualify a complete-volume campaign.

Once all four rounds have checked releases:

```sh
sw host runtime certify-base-campaign PLAN_ID \
  --request-id CERTIFICATE_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID
sw host runtime base-campaigns
```

The request contains no success flag or supplied receipts. The runtime resolves the frozen complete source, both clone layouts, exact write/cold predecessors and releases. Each receipt must cover every native-bound volume. The two clones require independent volume identities and different guest boots; equal numeric PostgreSQL OIDs across copied clusters are allowed. Current source snapshots, storage selections and positive native inactivity are checked before initial acknowledgement. A changed selected layout refuses boot or certification.

The certificate and both member mappings commit atomically. They retain the source snapshot-set digest and hashes of the actual stored probe, boot, release, inspection and challenge records. Lost replies reuse the committed certificate. Completed replay and passive graph reads require no native effects. Source, request and member bindings are immutable; later component changes invalidate the retained graph.

After certification, release the plan's retention with `sw host runtime abandon-base-verification PLAN_ID`. Then destroy its disposable verification machines through the normal checked runtime destruction API. An active plan deliberately retains its volumes. Abandoning the plan and destroying the clones preserve the certificate, original machine/layout records and all component receipts. Completed certification replay and passive reads still work after a registry reopen without the removed native devices. This cleanup does not release the sealed builder or publish an application base.

## The local gate

Registry schema 71 adds `local-base-gate`. A plan, its certificate and a publication made from it record a `gate`: `complete-campaign-v1` for the two-clone campaign above, or `local-gate-v1` for one clone booted once. A record without a gate predates schema 71 and is a complete campaign. Request the local gate with one clone and no second machine:

```sh
sw host runtime prepare-base-verification CANDIDATE_ID --gate local-gate-v1 \
  --storage-layout-id SOURCE_LAYOUT_ID --first-machine CLONE_ID --request-id PLAN_REQUEST_ID
```

Run the write round only: start, reserve, inspect, probe, stop and release. The runtime refuses a second boot of the clone at step `phase`, and `certify-base-campaign` then records one member with a write probe and its release and no cold proof. Those members go to `base_local_gate_members`; triggers keep a certificate on its plan's gate and refuse a campaign member under a local certificate. The gate is immutable on every record. The local gate proves no cold persistence and no independence between clones. Use the complete campaign after a change to the layout, storage profile, kernel, clone recipe or identity recipe. A candidate sealed by a companion older than schema 71 refuses the one-clone challenge at the probe.

## Filesystem effects

The selected verifier commits a guest intent before touching the volume markers. It uses a unique `.sw-base-verification-PLAN_ID` directory at each declared filesystem root. The immutable payload binds the source challenge, write step, machine, layout and logical volume identity. Current native serials remain in the boot envelope and are excluded from the persistent payload because they may change on cold boot.

Corresponding clone filesystems use the same plan-specific directory name. A shared filesystem therefore encounters the peer's different marker and refuses ownership. The writer checks directory/file ownership, modes, device identity, links, exact bytes and publication scratch. It fsyncs each file and directory before returning the whole-layout receipt. No complete receipt is returned after a partial volume set.

Cold persistence never creates a missing marker or repairs ambiguous publication. A write retry can recover a complete, positively identified scratch/publication; partial or foreign bytes remain available for inspection. Marker mutations stay on disposable verification volumes until their existing ownership-checked destruction. The sealed source is untouched, and this protocol grants no arbitrary file deletion or SQL authority.

## Evidence limits and remaining gates

Source tests execute actual private filesystem writes, reopen, alias refusal, link/partial-file recovery and root-owned wrong-UID cases. Unix/SQLite tests exercise the real certificate and lifecycle owners with explicit prior guest/application/SQL/Git inputs and doubled native VM/storage effects. They do not prove actual KVM/ZFS or real application data independence. Native complete-volume campaigns and real MIS/frontend workflows remain unqualified. Reusable-content and credential policy, expected application-head publication, ticket consumption, normal Somewhere integration, fleet conversion/retirement and Apple verification still require their original gates. The installed schema-43 runtime and reboot fixtures remain pinned; no existing VM has been converted by this source unit.
