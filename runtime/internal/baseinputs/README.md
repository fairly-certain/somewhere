# Application code input sets

`Capture` exports the repository manifest's pinned default commits from local
sources and includes the embedded provisioning bundle. `Verify` checks private
copies of an explicitly approved complete input set. Both run under the calling
user. Neither contacts the management service or operates a machine.

`Materialize` runs in an ordinary Linux guest account. It uses the verifier's
still-open private snapshot to install all pinned checkouts and provisioning
files into a new directory. It creates canonical Git origins and default-branch
tracking without contacting those origins. Publication uses an atomic Linux
no-replacement rename. It refuses existing destinations, including empty ones.
The private receipt binds installed code to the approved manifest digest.

`VerifyMaterialized` checks that receipt, every provisioning file and installed
repository against the approved input set. It refuses changed branches, refs,
tracked files, hidden index entries, incomplete history and local execution
configuration. Build output may be ignored or untracked. Verification never
contacts repository origins, resets or repairs a checkout. Approved base
provisioning uses this boundary before setup and before success.

The immutable plan owns source selection. The manifest owns exact file bytes.
Git graph validation operates in independent temporary repositories, with host
Git configuration, replacement refs and hooks excluded. Failed capture retains
its plan and completed exports for retry. It publishes its final manifest only
after the same verifier that consumers use accepts every file and repository.

These artifacts establish code inputs, not database or workload evidence. The
[runbook](../../../docs/runtime/bases/base-inputs.md) describes the format,
operator checks and remaining application-base boundary.

Data preparation now checks the complete local slice before fresh completion
or cached acknowledgement. It inspects the exact generated marker, local table
inventory, fetch policy, selected rows and counts through read-only sessions.
This is a current observation. Sealing still needs writer exclusion and clean
shutdown before capture.

`PrepareSealingInputs` freezes a completed data result and its original data
approval without contacting a guest or database. `LoadSealingInputs` checks
that immutable metadata. The finalisation contract
keeps metadata approval separate from current verification and publication.

`VerifySealingData` is the preparation owner's root guest verifier.
It checks root-owned binding/payload files, its executable identity, retained
guest metadata and the approved guest account before local read-only inspection.
It requires the parent's existing workspace lease and never unlocks it.
Build/data configuration resolves workspace paths under the approved guest user.
The caller's root home cannot select the database marker location.

Before database inspection, sealing now rechecks complete repository inputs.
It opens the original approved companion and verifies its full digest and mode.
It then runs that descriptor as UID/GID 1000 with cleared supplementary groups.
The child inherits the parent's workspace lease and process group.
It checks the retained build input cache, installed provisioning files and Git
state through `VerifyMaterialized`. It never refreshes or repairs a checkout.
This uses the original companion's policy, preserving earlier build approvals.
The repository check allows 20 minutes. Its preparation parent allows 25
minutes for repository and local data checks. The application API and client
allow 30 minutes, including delivery and shutdown. Bootstrap keeps its existing
three-minute limit. Earlier pinned recipes retain their original limits.
It adds no verification success flag or base publication endpoint.

Native verification passed against the completed local tenant slice.
Later management-service qualification also passed delivery, application writer
shutdown and clean capture. The finalisation contract records those separate
proofs. The hidden command alone does not finalise a base.

`PrepareSealingData` additionally retains the exact public npm routing file
under the root reservation. It records intent before the non-replacing move,
preserves the inode and recovers interrupted ownership changes. Active guest
login processes refuse this mutation. Its routing digest is preparation evidence,
not clean database shutdown or capture evidence. The preparation parent must
still stop application writers and retain exclusion throughout shutdown.

The strict file opener rejects symlinks during kernel path resolution. Database
markers and inherited lease checks share this boundary with root sealing files.
Native routing tests use temporary files in a disposable guest. The later
application capture retained the builder's approved public npm file under its
root reservation. Earlier captured preparations keep their original recipes.


`RunCloneInspection` checks a separate current-clone binding against the unchanged
source approval. It shares repository, metadata and local SQL inspection with
sealing. Its selected executable also owns the current identity, credential and
tool checks. The tool child drops root privileges before running user-owned
executables and passes the workspace lease to every probe.

The root worker retains an immutable receipt for same-step replay.
That initial receipt does not establish isolation, cold persistence or base
publication. The runtime retains its boot reservation until later campaign
work or checked abandonment. See the verification workflow.

`RunCloneRepositoryProbe` owns the fixed Git part of clone verification.
Its root-owned spec names a challenge for two independent roots.
The root worker checks its selected executable, current identity and original
companion before admitting the child under the workspace lease.
The child loads the binding before permanently dropping to UID/GID 1000.
Mutating Git commands retain the lease and admitted process group.

Each repository receives one deterministic annotated tag in
`refs/forge-runtime/base-verification/<plan-id>`. Its content names the clone,
root, nonce and original pinned commit. HEAD and tracked files stay unchanged.
The probe checks the complete original inputs and installed provisioning bundle.
It extends the strict repository policy only for that exact tag and reference.
Ordinary `VerifyMaterialized` still refuses these extra references.

Retry admits only its own exact dangling tag after a lost acknowledgement.
It refuses foreign objects, references and tracked changes without changing them.
Git syncs committed objects and references before acknowledging a write.
A persistence step requires the root-owned write receipt and a different boot.
It checks the original marker without recreating a missing reference.
The worker retains a separate immutable repository receipt for exact replay.

This executor does not implement SQL probes, host journal acknowledgement,
campaign completion or publication. Those remain separate gates.

`RunCloneProbe` combines inherited application inspection with the fixed Git
and local SQL probes. It keeps the original source approval and companion.
The private repository check admits only its own expected runtime tag.
The inherited metadata, public configuration and complete local SQL slice still
use the sealing policy. Installed tools and credential absence remain mandatory.

The SQL adapter connects through the local PostgreSQL Unix socket as `postgres`.
Its port comes from the reviewed recipe. It accepts no caller SQL or credentials.
The child keeps the workspace lease and process group with a sterile environment.
The worker requires PostgreSQL fsync and full-page writes. Marker commits use
`synchronous_commit=on` in a separate database, `forge_runtime_verification`.
No probe changes the inherited application database or fetches QA data.

The worker retains a root-owned create intent before contacting PostgreSQL.
It then records the created database's catalog OID before any marker write.
An existing database without that checked owner refuses, including after a lost
create acknowledgement. Intent alone does not establish database ownership.
This ambiguous state retains its records and needs checked recovery.

The marker transaction creates one fixed table and one exact challenge row.
Retry checks the reserved catalog and accepts only its own committed marker.
It refuses foreign rows, tables, routines, RLS and changed database identity.
Persistence requires a full write receipt from a different guest boot.
It checks the original database OID and marker without recreating missing state.
The combined receipt binds the inherited inspection, Git proof and SQL proof.
Host campaign acknowledgement and publication remain separate, unfinished gates.

No test runs the probe against a native PostgreSQL cluster. The opt-in test that did,
`TestNativeSQLProbeOwnershipAndRecovery`, was removed on 18 November 2026, since nothing
ran it.

The [public build work review](../../../docs/runtime/bases/public-build-work.md) now selects exact producer documents and captured files without host paths or guest effects.
The selected companion checks its own identity, and the typed execution result retains the exact persisted build-result digest.
Actual captured Git fixtures and JSON/data-plan byte contracts are source checks only. The restricted reusable-builder profile and runtime work owner
remain in progress. This dependency grants no publication authority and changes no installed runtime or existing machine.
All original native/application/workflow/conversion/retirement/Apple gates remain required.
